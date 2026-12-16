use std::time::Duration;

use anyhow::Context;
use bdk_esplora::esplora_client::Amount;
use bitcoin::address::NetworkUnchecked;
use bitcoin::secp256k1::{schnorr, Keypair, PublicKey};
use bitcoin::{Address, OutPoint, Psbt};
use log::{info, warn};

use ark::{musig, ArkInfo, Vtxo};
use ark::board::legacy as board;
use ark::board::{funding_script_pubkey, UncheckedBoardParams};
use ark::vtxo::Full;
use ark::fees::{BoardFees, validate_and_subtract_fee};
use bitcoin_ext::{BlockHeight, P2TR_DUST};
use server_rpc::{
	protos, ServerConnection, TryFromBytes, MAX_BOARD_COSIGN_ATTESTATION_SIZE,
	MAX_NB_BOARD_FUNDING_INPUTS,
};

use crate::{Wallet, WalletVtxo};
use crate::actions::{DriveMode, WalletActionId};
use crate::actions::board::{self as action};
use crate::actions::board_legacy::{BoardLegacy, BoardRecovery, Progress, board_action_id};
use crate::movement::{MovementStatus, update::MovementUpdate};
use crate::onchain::checks;
use crate::persist::models::{PendingBoard, StoredBoard};
use crate::subsystem::{BoardMovement, Subsystem};
use crate::vtxo::VtxoStateKind;

/// Where to send the funding transaction of a board, and what the board commits to.
///
/// Created by [BoardBuilder::funding_address] and passed unchanged to
/// [Wallet::board_psbt].
///
/// Only fund the address after [Wallet::board_psbt] returned `Ok`. Until then
/// you hold no signed exit transaction: coins sent to the address stay locked
/// until the expiry height, and after it the server can sweep them alone.
///
/// The address holds a board cosign session the server keeps for a short time. Call
/// [Wallet::board_psbt] right away, and only once: the server signs one exit
/// transaction per session. A changed funding transaction needs a new address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardFundingSession {
	address: Address<NetworkUnchecked>,
	user_pubkey: PublicKey,
	expiry_height: BlockHeight,
	/// The server's board cosign session. Absent on addresses made for the legacy
	/// board endpoints.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	session: Option<BoardSession>,
}

/// The ephemeral server key and nonce the server made for one board.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BoardSession {
	ephemeral_server_pubkey: PublicKey,
	#[serde(with = "ark::encode::serde")]
	server_pub_nonce: musig::PublicNonce,
}

impl BoardFundingSession {
	pub fn user_pubkey(&self) -> PublicKey {
		self.user_pubkey
	}

	/// Smallest funding output accepted by this session and fee schedule.
	pub fn minimum_gross_amount(&self, ark_info: &ArkInfo) -> Option<Amount> {
		let min = ark_info.min_board_amount.max(P2TR_DUST);
		match self.session {
			Some(_) => minimum_gross_with_fees(min, &ark_info.fees.board),
			None => Some(min),
		}
	}

	/// Validate the signed exit against the funding terms reviewed by the caller.
	pub fn validate_exit_proof(
		&self, proof: &Vtxo<Full>, tx: &bitcoin::Transaction, server_pubkey: PublicKey,
	) -> anyhow::Result<()> {
		ensure!(proof.user_pubkey() == Some(self.user_pubkey) && proof.server_pubkey() == server_pubkey
			&& proof.expiry_height() == self.expiry_height,
			"board exit evidence does not match the original keys or expiry");
		if let Some(session) = &self.session {
			let expected = funding_script_pubkey(
				self.user_pubkey, server_pubkey, session.ephemeral_server_pubkey, self.expiry_height,
			);
			let output = tx.output.get(proof.chain_anchor().vout as usize)
				.context("board proof funding output is missing")?;
			ensure!(output.script_pubkey == expected && self.address().script_pubkey() == expected,
				"board exit evidence does not match the original funding script");
			proof.validate(tx)?;
		} else {
			validate_legacy_board_exit_proof(proof, tx, server_pubkey)?;
		}
		Ok(())
	}

	pub fn address(&self) -> &Address {
		self.address.assume_checked_ref()
	}

	pub fn expiry_height(&self) -> BlockHeight {
		self.expiry_height
	}
}

/// The embedding wallet can persist the exact board cosign boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardProtection {
	/// About to send a first request to a single-use cosign session.
	CosignStarted,
	/// Validated cosign evidence is ready. Funding is still unbroadcast.
	Cosigned,
}

/// Configures a board, created by [Wallet::board].
///
/// Set [BoardBuilder::amount] or [BoardBuilder::all] and call [BoardBuilder::build] to
/// fund the board from the on-chain wallet, or call [BoardBuilder::funding_address] to
/// fund it elsewhere.
///
/// ```no_run
/// # async fn example(wallet: bark::Wallet, other_wallet_psbt: bitcoin::Psbt) -> anyhow::Result<()> {
/// use bitcoin::Amount;
/// use bitcoin_ext::BlockDelta;
///
/// // Fund from the on-chain wallet, expiring after roughly one day.
/// let tip = wallet.chain().tip().await?;
/// let board = wallet.board()
/// 	.expiry(tip + BlockDelta::new(144))
/// 	.amount(Amount::from_sat(100_000))
/// 	.build().await?;
///
/// // Fund from another wallet, e.g. as a payjoin receiver. Persist `funding` (it
/// // implements serde) until the PSBT arrives. Nobody broadcasts the funding
/// // transaction before `board_psbt` returns.
/// let funding = wallet.board().funding_address().await?;
/// let address = funding.address();
/// // ... the other wallet builds `other_wallet_psbt` paying `address` ...
/// let board = wallet.board_psbt(other_wallet_psbt, &funding).await?;
/// # Ok(())
/// # }
/// ```
pub struct BoardBuilder<'a> {
	user_pubkey: Option<PublicKey>,
	wallet: &'a Wallet,
	amount: Option<BoardAmount>,
	expiry_height: Option<BlockHeight>,
}

enum BoardAmount {
	Exact(Amount),
	All,
}

impl<'a> BoardBuilder<'a> {
	/// The block height at which the vtxo expires.
	///
	/// Defaults to [Config::board_lifetime](crate::Config::board_lifetime) blocks
	/// from the tip, capped at the server's [ArkInfo::vtxo_lifetime]. An expiry
	/// further out than the server's vtxo lifetime is an error.
	pub fn expiry(mut self, expiry_height: BlockHeight) -> Self {
		self.expiry_height = Some(expiry_height);
		self
	}

	/// Use a board key already reserved by the embedding wallet.
	pub fn user_pubkey(mut self, user_pubkey: PublicKey) -> Self {
		self.user_pubkey = Some(user_pubkey);
		self
	}

	/// Board the given amount from the on-chain wallet.
	///
	/// NB we will spend a little more onchain to cover fees.
	pub fn amount(mut self, amount: Amount) -> Self {
		self.amount = Some(BoardAmount::Exact(amount));
		self
	}

	/// Board all the funds in the on-chain wallet.
	pub fn all(mut self) -> Self {
		self.amount = Some(BoardAmount::All);
		self
	}

	/// Fund the board from the on-chain wallet and board it.
	///
	/// Returns an error if neither [BoardBuilder::amount] nor [BoardBuilder::all] is
	/// set, or if no onchain wallet is configured.
	pub async fn build(self) -> anyhow::Result<PendingBoard> {
		let wallet = self.wallet;
		let amount = self.amount.as_ref()
			.context("set an amount or all() before building a board")?;
		let onchain = wallet.inner.onchain.as_ref()
			.ok_or_else(|| anyhow!("no onchain wallet configured; cannot board"))?;

		let funding = self.make_funding_address().await?;
		let addr = funding.address().clone();
		let fee_rate = wallet.inner.chain.fee_rates().await.regular;

		let signed_psbt = {
			let mut onchain = onchain.write().await;
			let board_spk = addr.script_pubkey();
			let board_psbt = match amount {
				BoardAmount::Exact(amount) => {
					let psbt = onchain.prepare_tx(&[(addr, *amount)], fee_rate).await?;
					checks::check_pays(&psbt.unsigned_tx, &[(board_spk, *amount)])
						.context("prepare_tx returned a transaction paying the wrong outputs")?;
					psbt
				},
				BoardAmount::All => {
					let psbt = onchain.prepare_drain_tx(addr, fee_rate).await?;
					checks::check_pays_only(&psbt.unsigned_tx, &board_spk)
						.context("prepare_drain_tx returned a transaction paying the wrong outputs")?;
					psbt
				},
			};

			if board_psbt.inputs.len() > MAX_NB_BOARD_FUNDING_INPUTS {
				bail!("We need {} inputs to board, exceeding the limit of {}",
					board_psbt.inputs.len(), MAX_NB_BOARD_FUNDING_INPUTS,
				);
			}

			// Sign only: a board that fails here must leave the wallet untouched.
			let unsigned = board_psbt.unsigned_tx.clone();
			let signed = onchain.sign_psbt(board_psbt).await?;
			checks::check_signed(&unsigned, &signed)
				.context("sign_psbt returned a PSBT that is not ready to broadcast")?;
			signed
		};

		wallet.board_psbt(signed_psbt, &funding).await
	}

	/// Derive a fresh key, open a board cosign session with the server and return the
	/// address to fund the board with.
	///
	/// Build an unsigned funding transaction paying it and pass both to
	/// [Wallet::board_psbt]. See [BoardFundingSession] for when to fund it.
	/// The funding transaction decides the amount, so setting one is an error.
	pub async fn funding_address(self) -> anyhow::Result<BoardFundingSession> {
		ensure!(self.amount.is_none(),
			"a board funded through funding_address() takes its amount from the funding tx",
		);
		self.make_funding_address().await
	}

	async fn make_funding_address(&self) -> anyhow::Result<BoardFundingSession> {
		let (mut srv, ark_info) = self.wallet.require_server().await?;
		let tip = self.wallet.inner.chain.tip().await?;
		let expiry_height = self.expiry_height.unwrap_or(
			tip + self.wallet.inner.config.board_lifetime.min(ark_info.vtxo_lifetime),
		);
		ensure!(expiry_height <= tip + ark_info.vtxo_lifetime,
			"board expiry height {} is more than the server's vtxo lifetime of {} blocks \
			past the tip {}", expiry_height, ark_info.vtxo_lifetime, tip,
		);
		let remaining = expiry_height.to_u32().saturating_sub(tip.to_u32());
		let min_lifetime = self.wallet.min_board_lifetime(&ark_info);
		ensure!(remaining > min_lifetime,
			"board expiry height {} is only {} blocks past the tip {}, it must be more than {}",
			expiry_height, remaining, tip, min_lifetime,
		);

		let user_pubkey = match self.user_pubkey {
			Some(key) => {
				self.wallet.pubkey_keypair(&key).await?
					.context("board funding address key is not from this wallet")?;
				key
			},
			None => self.wallet.derive_store_next_keypair().await?.0.public_key(),
		};
		let resp = match srv.board_client.start_cosign_session(protos::Empty {}).await {
			Ok(resp) => resp.into_inner(),
			Err(status) if status.code() == tonic::Code::Unimplemented => {
				return self.wallet.make_board_funding_address(&ark_info, user_pubkey, expiry_height).await;
			}
			Err(status) => return Err(status).context("error preparing board"),
		};
		let session = BoardSession {
			ephemeral_server_pubkey: PublicKey::from_bytes(&resp.ephemeral_server_pubkey)
				.context("invalid ephemeral server pubkey from server")?,
			server_pub_nonce: musig::PublicNonce::from_bytes(&resp.ephemeral_server_pub_nonce)
				.context("invalid ephemeral server nonce from server")?,
		};

		let properties = self.wallet.inner.db.read_properties().await?.context("Missing config")?;
		let script = funding_script_pubkey(
			user_pubkey, ark_info.server_pubkey, session.ephemeral_server_pubkey, expiry_height,
		);
		let address = Address::from_script(&script, properties.network)?;
		Ok(BoardFundingSession {
			address: address.into_unchecked(),
			user_pubkey,
			expiry_height,
			session: Some(session),
		})
	}
}

impl Wallet {
	/// Validate the same funding terms used by the pre-cosign path.
	pub fn validate_board_funding_psbt(
		psbt: &Psbt, funding: &BoardFundingSession, ark_info: &ArkInfo,
	) -> anyhow::Result<()> {
		checked_board_funding(psbt, funding, ark_info).map(|_| ())
	}

	/// The server funding-input limit shared by board construction and callers
	/// reviewing an externally built proposal. This is entirely local.
	pub fn validate_board_funding_inputs(psbt: &Psbt) -> anyhow::Result<()> {
		ensure!(
			psbt.unsigned_tx.input.len() <= MAX_NB_BOARD_FUNDING_INPUTS,
			"funding tx has {} inputs, exceeding the limit of {}",
			psbt.unsigned_tx.input.len(),
			MAX_NB_BOARD_FUNDING_INPUTS,
		);
		Ok(())
	}
	/// Resume only the approved funding outpoint.
	pub async fn resume_board(&self, funding: OutPoint) -> anyhow::Result<Option<PendingBoard>> {
		let id = board_action_id(funding);
		let Some(checkpoint) = self.inner.db.get_wallet_action_checkpoint(&id).await? else {
			return self.resume_cosigned_board(funding).await;
		};
		if let Some(board) = checkpoint.as_board() {
			let stored = self.inner.db.get_board(&id).await?.context("board missing from board table")?;
			let pending = pending_stored_board(&stored, board.vtxo_id);
			if let Err(error) = self.drive_action::<action::Board>(&id, DriveMode::UntilParkOrDone).await {
				warn!("Board {id} resume parked: {error:#}");
			}
			return Ok(Some(pending));
		}
		let board = checkpoint.into_board_legacy().context("funding action is not a board")?;
		let pending = PendingBoard {
			funding_tx: board.funding()?.clone(),
			vtxos: vec![board.vtxo_id],
			amount: board.amount,
			movement_id: board.movement_id,
		};
		if let Err(error) = self.drive_action::<BoardLegacy>(&id, DriveMode::UntilParkOrDone).await {
			warn!("Board {id} resume parked: {error:#}");
		}
		Ok(Some(pending))
	}

	/// The caller has approved this exact, previously cosigned funding. Recover
	/// an interrupted handoff between persisting the cosign and starting its action.
	async fn resume_cosigned_board(&self, funding: OutPoint) -> anyhow::Result<Option<PendingBoard>> {
		let id = board_action_id(funding);
		let Some(stored) = self.inner.db.get_board(&id).await? else { return Ok(None) };
		let Some(mut checkpoint) = self.try_lock_action::<action::Board>(&id).await? else { return Ok(None) };
		let movement = self.board_movement(funding).await?.context("board funding movement missing")?;
		if movement.status != MovementStatus::Pending {
			return Ok(None);
		}
		let params = stored.params().check().context("invalid stored board terms")?;
		let vtxo = params.build_vtxo(stored.exit_sig).context("invalid stored board exit signature")?;
		let pin = self.properties().await?.server_pubkey.context("board server identity is missing")?;
		let signed_tx = action::to_broadcast(&stored)?.context("resuming a cosigned board requires signed funding")?;
		ensure!(params.utxo() == funding && signed_tx.compute_txid() == funding.txid
			&& vtxo.server_pubkey() == pin && movement.id == stored.movement_id
			&& movement.output_vtxos.as_slice() == [vtxo.id()],
			"stored board proof does not match the approved funding and movement");
		let pending = pending_stored_board(&stored, vtxo.id());
		if checkpoint.get().is_none() {
			checkpoint.create(self, action::Board {
				id, vtxo_id: vtxo.id(), progress: action::Progress::Broadcasting,
				recovery: BoardRecovery::Pending,
			}).await?;
		}
		if let Err(error) = self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone).await {
			warn!("Board recovery parked: {error:#}");
		}
		Ok(Some(pending))
	}

	pub(crate) async fn load_board_checkpoint(&self, id: &WalletActionId) -> anyhow::Result<Option<BoardLegacy>> {
		Ok(self.inner.db.get_wallet_action_checkpoint(id).await?
			.and_then(|checkpoint| checkpoint.into_board_legacy()))
	}

	#[cfg(test)]
	pub(crate) async fn store_board_checkpoint(&self, board: &BoardLegacy) -> anyhow::Result<()> {
		self.inner.db.upsert_wallet_action_checkpoint(&board.id, &board.clone().into()).await
	}

	/// Targeted indexed movement lookup for response-loss recovery.
	pub async fn board_movement(&self, funding: OutPoint) -> anyhow::Result<Option<crate::movement::Movement>> {
		let Some(id) = self.inner.db.get_movement_id_by_action(&board_action_id(funding)).await? else { return Ok(None) };
		self.inner.db.get_movement_by_id(id).await.map(Some)
	}

	/// Read the exact action's VTXO and whether its funding is on-chain or in the mempool.
	pub async fn board_checkpoint_status(
		&self, funding: OutPoint,
	) -> anyhow::Result<Option<(ark::VtxoId, bool)>> {
		let id = board_action_id(funding);
		let Some(checkpoint) = self.inner.db.get_wallet_action_checkpoint(&id).await? else {
			return Ok(None);
		};
		if let Some(board) = checkpoint.as_board() {
			return Ok(Some((board.vtxo_id, matches!(board.progress, action::Progress::Registering { .. }))));
		}
		let board = checkpoint.into_board_legacy().context("funding action is not a board")?;
		ensure!(board.funding_txid()? == funding.txid, "board checkpoint funding does not match its identity");
		Ok(Some((board.vtxo_id, matches!(board.progress, Progress::Confirming { .. }))))
	}

	/// Read the complete exit evidence owned by this exact board.
	pub async fn board_exit_proof(
		&self, funding: OutPoint, tx: &bitcoin::Transaction, user_key_index: u32,
	) -> anyhow::Result<Option<Vtxo<Full>>> {
		let id = board_action_id(funding);
		let (proof, legacy) = if let Some(stored) = self.inner.db.get_board(&id).await? {
			ensure!(action::to_broadcast(&stored)?.as_ref() == Some(tx),
				"board funding does not match the signed transaction");
			(stored.params().check()?.build_vtxo(stored.exit_sig)?, false)
		} else if let Some(board) = self.load_board_checkpoint(&id).await? {
			ensure!(board.to_broadcast()?.as_ref() == Some(tx),
				"board checkpoint funding does not match the signed transaction");
			let proof = match board.progress {
				Progress::Broadcasting { signed_vtxo } => signed_vtxo,
				Progress::Confirming { .. } => self.get_full_vtxo(board.vtxo_id).await?,
			};
			ensure!(proof.id() == board.vtxo_id, "board checkpoint VTXO mismatch");
			(proof, true)
		} else {
			let Some(movement) = self.board_movement(funding).await? else { return Ok(None) };
			let [vtxo_id] = movement.output_vtxos.as_slice() else { return Ok(None) };
			let Some(proof) = self.inner.db.get_full_vtxo(*vtxo_id).await? else { return Ok(None) };
			(proof, true)
		};
		let pin = self.properties().await?.server_pubkey.context("board server identity is missing")?;
		let key = self.peek_keypair(user_key_index).await?;
		ensure!(proof.chain_anchor() == funding && proof.user_pubkey() == Some(key.public_key())
			&& proof.server_pubkey() == pin, "board exit evidence does not match the funding or wallet key");
		if legacy {
			validate_legacy_board_exit_proof(&proof, tx, pin)?;
		} else {
			proof.validate(tx)?;
		}
		Ok(Some(proof))
	}

	/// Keep the funding principal visible until Bark observes it on the network.
	pub async fn board_needs_local_funding_projection(&self, funding: OutPoint) -> anyhow::Result<bool> {
		Ok(self.board_checkpoint_status(funding).await?.is_some_and(|(_, observed)| !observed))
	}

	/// Start configuring a board. See [BoardBuilder].
	pub fn board(&self) -> BoardBuilder<'_> {
		BoardBuilder { wallet: self, amount: None, expiry_height: None, user_pubkey: None }
	}

	/// Board a [ark::Vtxo] with the given amount.
	///
	/// Shorthand for `self.board().amount(amount).build()`.
	pub async fn board_amount(&self, amount: Amount) -> anyhow::Result<PendingBoard> {
		self.board().amount(amount).build().await
	}

	/// Board a [ark::Vtxo] with all the funds in your onchain wallet.
	///
	/// Shorthand for `self.board().all().build()`.
	pub async fn board_all(&self) -> anyhow::Result<PendingBoard> {
		self.board().all().build().await
	}

	/// Rebuilds the [BoardFundingSession] of a funding address created before bark
	/// 0.9.0, from the user pubkey and expiry height stored alongside it.
	///
	/// Only for boards funded through the removed `board_funding_address`. If the
	/// server's key or exit delta changed since, the rebuilt address won't match and
	/// [Wallet::board_psbt] refuses the PSBT.
	#[deprecated(note = "only for funding addresses created before bark 0.9.0")]
	pub async fn legacy_board_funding_address(
		&self,
		user_pubkey: PublicKey,
		expiry_height: BlockHeight,
	) -> anyhow::Result<BoardFundingSession> {
		let (_, ark_info) = self.require_server().await?;
		self.pubkey_keypair(&user_pubkey).await?
			.context("board funding address key is not from this wallet")?;
		self.make_board_funding_address(&ark_info, user_pubkey, expiry_height).await
	}

	async fn make_board_funding_address(
		&self,
		ark_info: &ArkInfo,
		user_pubkey: PublicKey,
		expiry_height: BlockHeight,
	) -> anyhow::Result<BoardFundingSession> {
		let properties = self.inner.db.read_properties().await?.context("Missing config")?;
		let builder = board::BoardBuilder::new(
			user_pubkey,
			expiry_height,
			ark_info.server_pubkey,
			ark_info.vtxo_exit_delta,
		).context("invalid board parameters")?;

		let address = Address::from_script(&builder.funding_script_pubkey(), properties.network)?;

		Ok(BoardFundingSession {
			address: address.into_unchecked(),
			user_pubkey,
			expiry_height,
			session: None,
		})
	}

	/// Blocks a board needs to confirm its funding tx before it has to be exited.
	fn min_board_lifetime(&self, ark_info: &ArkInfo) -> u32 {
		let required = u32::try_from(ark_info.required_board_confirmations).unwrap_or(u32::MAX);
		self.inner.config.vtxo_exit_margin.to_u32().saturating_add(required)
	}

	pub fn board_funding_has_time(&self, expiry: BlockHeight, tip: BlockHeight, info: &ArkInfo) -> bool {
		expiry.to_u32().saturating_sub(tip.to_u32()) > self.min_board_lifetime(info)
	}

	pub async fn pending_boards(&self) -> anyhow::Result<Vec<PendingBoard>> {
		let mut pending = self.legacy_boards_in_progress().await?
			.into_iter()
			.map(|b| Ok(PendingBoard {
				funding_tx: b.funding()?.clone(),
				vtxos: vec![b.vtxo_id],
				amount: b.amount,
				movement_id: b.movement_id,
			}))
			.collect::<anyhow::Result<Vec<_>>>()?;
		for board in self.boards_in_progress().await? {
			let stored = self.inner.db.get_board(&board.id).await?
				.context("board is missing from the board table")?;
			pending.push(PendingBoard {
				funding_tx: stored.funding_psbt.unsigned_tx,
				vtxos: vec![board.vtxo_id],
				amount: stored.vtxo_amount,
				movement_id: stored.movement_id,
			});
		}
		Ok(pending)
	}

	/// Returns every in-progress board checkpoint of the board service.
	pub(crate) async fn boards_in_progress(&self) -> anyhow::Result<Vec<action::Board>> {
		Ok(self.inner.db.get_all_wallet_action_checkpoints().await?
			.into_iter()
			.filter_map(|cp| cp.into_board())
			.collect())
	}

	/// Returns every in-progress legacy board checkpoint.
	pub(crate) async fn legacy_boards_in_progress(&self) -> anyhow::Result<Vec<BoardLegacy>> {
		Ok(self.inner.db.get_all_wallet_action_checkpoints().await?
			.into_iter()
			.filter_map(|cp| cp.into_board_legacy())
			.collect())
	}

	/// Queries the database for any VTXO that is an unregistered board whose funding
	/// transaction has reached the chain. There is a lag time between when a board is
	/// created and when it becomes spendable.
	///
	/// A board bark does not broadcast itself is left out until its funding
	/// transaction shows up: nothing has moved on-chain yet, and the party holding the
	/// signatures may never send it.
	///
	/// See [Wallet::sync_pending_boards].
	pub async fn pending_board_vtxos(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		// A board still in `Broadcasting` has not been seen on the network, so
		// nothing has moved and its vtxo may not even be stored yet.
		let mut vtxo_ids = self.legacy_boards_in_progress().await?.into_iter()
			.filter(|b| !matches!(b.progress, Progress::Broadcasting { .. }))
			.map(|b| b.vtxo_id)
			.collect::<Vec<_>>();
		vtxo_ids.extend(self.boards_in_progress().await?.into_iter()
			.filter(|b| !matches!(b.progress, action::Progress::Broadcasting { .. }))
			.map(|b| b.vtxo_id));

		let mut vtxos = Vec::with_capacity(vtxo_ids.len());
		for vtxo_id in vtxo_ids {
			let vtxo = self.get_vtxo_by_id(vtxo_id).await?;
			// We can silently filter out exited VTXOs, next time we sync they will be dropped from
			// the pending list. A spent one means the funding tx was double-spent and the board
			// action is being torn down, which will likewise drop it from the pending list.
			match vtxo.state.kind() {
				VtxoStateKind::Locked => vtxos.push(vtxo),
				VtxoStateKind::Exited | VtxoStateKind::Spent => continue,
				VtxoStateKind::Spendable => {
					warn!("Pending board VTXO {} has unexpected state: {:?}", vtxo_id, vtxo.state);
					debug_assert!(false, "all pending board vtxos should be locked, spent or exited");
				}
			}
		}

		Ok(vtxos)
	}

	/// Drives every in-progress board until it parks, a step fails, or it finishes.
	///
	/// An error on one board is logged and does not stop the others.
	/// It skips any board that another caller is already driving.
	///
	/// See [`crate::actions::board`] and [`crate::actions::board_legacy`].
	pub async fn sync_pending_boards(&self) -> anyhow::Result<()> {
		let legacy = self.legacy_boards_in_progress().await?;
		let boards = self.boards_in_progress().await?;
		if legacy.is_empty() && boards.is_empty() {
			return Ok(());
		}

		info!("Syncing {} pending boards", legacy.len().saturating_add(boards.len()));
		for board in legacy {
			let id = board.id();
			if let Err(e) = self.drive_action::<BoardLegacy>(&id, DriveMode::UntilParkOrDone).await {
				warn!("Failed to sync board {}: {:#}", id, e);
			}
		}
		for board in boards {
			let id = board.id();
			if let Err(e) = self.drive_action::<action::Board>(&id, DriveMode::UntilParkOrDone).await {
				warn!("Failed to sync board {}: {:#}", id, e);
			}
		}
		Ok(())
	}

	/// Board a [ark::Vtxo] from a funding PSBT.
	///
	/// The PSBT must pay to `funding`, made by [BoardBuilder::funding_address].
	/// It may have been built anywhere: the board output is found by matching the
	/// board funding script-pubkey, so it may sit at any index alongside
	/// any other outputs.
	///
	/// Broadcasting follows from the PSBT rather than being chosen by the caller. A
	/// finalised PSBT bark broadcasts itself; an unfinalised one leaves the missing
	/// signatures, and so the broadcast, with another party, and bark waits for the
	/// transaction to appear.
	///
	/// Nobody may broadcast the funding transaction before this returns `Ok`. The
	/// exit transaction spends `psbt.unsigned_tx.compute_txid()`, so the txid must be
	/// final when you call this. A transaction paying the board output under
	/// another txid — added input, fee bump, payjoin sender falling back to its
	/// original — has no exit: its coins stay locked until the expiry height, and
	/// after it the server can sweep them alone.
	///
	/// A `funding` cosigns once. For a changed funding transaction, make a new
	/// funding address and PSBT. A `funding` made for the legacy endpoints, by
	/// [Wallet::legacy_board_funding_address], can be cosigned again.
	///
	/// Refuses a `funding` too close to its expiry to confirm and register in time.
	///
	/// A receiver contributing its own input, signed `SIGHASH_ALL`, would bind the
	/// sender to the boarded transaction
	///
	/// Refuses a PSBT with an input that isn't native segwit: such an input gains a
	/// scriptSig when finalised, which changes the txid.
	pub async fn board_psbt(
		&self,
		board_psbt: Psbt,
		funding: &BoardFundingSession,
	) -> anyhow::Result<PendingBoard> {
		self.board_psbt_inner(board_psbt, funding, |_| Ok(()), false).await
	}

	/// Let the embedding wallet record single-use cosign admission and verified evidence.
	/// A callback error stops the operation before the corresponding external effect.
	pub async fn board_psbt_with_protection(
		&self, board_psbt: Psbt, funding: &BoardFundingSession,
		persist: impl FnMut(BoardProtection) -> anyhow::Result<()> + Send,
	) -> anyhow::Result<PendingBoard> {
		self.board_psbt_inner(board_psbt, funding, persist, true).await
	}

	async fn board_psbt_inner(
		&self, board_psbt: Psbt, funding: &BoardFundingSession,
		mut persist: impl FnMut(BoardProtection) -> anyhow::Result<()> + Send, managed_exit: bool,
	) -> anyhow::Result<PendingBoard> {
		let (mut srv, ark_info) = self.require_server().await?;

		let expiry_height = funding.expiry_height;
		let tip = self.inner.chain.tip().await?;
		let remaining = expiry_height.to_u32().saturating_sub(tip.to_u32());
		let min_lifetime = self.min_board_lifetime(&ark_info);
		ensure!(self.board_funding_has_time(expiry_height, tip, &ark_info),
			"board funding address expires at height {} and only has {} blocks left, \
			it needs more than {}; use a new funding address",
			expiry_height, remaining, min_lifetime,
		);

		let (_, user_keypair) = self.pubkey_keypair(&funding.user_pubkey).await?
			.context("board funding address key is not from this wallet")?;

		// The server caps funding inputs. `board` checks this for txs we build; a
		// tx built elsewhere has to be checked here too.
		ensure!(board_psbt.unsigned_tx.input.len() <= MAX_NB_BOARD_FUNDING_INPUTS,
			"funding tx has {} inputs, exceeding the limit of {}",
			board_psbt.unsigned_tx.input.len(), MAX_NB_BOARD_FUNDING_INPUTS,
		);

		// A funding tx that only becomes final close to expiry would confirm when
		// the server can already sweep it.
		if board_psbt.unsigned_tx.is_lock_time_enabled() {
			match board_psbt.unsigned_tx.lock_time {
				bitcoin::absolute::LockTime::Blocks(height) => ensure!(
					height.to_consensus_u32() <= tip.to_u32().saturating_add(1),
					"funding tx is locked until height {}, it must be final in the next block", height,
				),
				bitcoin::absolute::LockTime::Seconds(_) => bail!("funding tx has a time-based locktime"),
			}
		}

		let properties = self.properties().await?;
		ensure!(funding.address.clone().require_network(properties.network).is_ok(),
			"board funding address network has changed");
		let BoardFunding { amount, fee, vtxo_amount, utxo } =
			checked_board_funding(&board_psbt, funding, &ark_info)?;
		let vout = utxo.vout;
		let id = board_action_id(utxo);
		let guard = self.inner.lock_manager.lock(&id, Duration::from_secs(10)).await?;
		ensure!(self.inner.db.get_wallet_action_checkpoint(&id).await?.is_none(),
			"board funding is already tracked");
		if let Some(movement) = self.board_movement(utxo).await? {
			ensure!(movement.status == MovementStatus::Pending, "board funding was already handled");
		}
		let required_confirmations = managed_exit
			.then(|| u32::try_from(ark_info.required_board_confirmations)).transpose()?;
		if let Some(stored) = self.inner.db.get_board(&id).await? {
			let session = funding.session.as_ref().context("stored board uses another funding protocol")?;
			ensure!(stored.funding_psbt == board_psbt && stored.user_pubkey == funding.user_pubkey
				&& stored.ephemeral_server_pubkey == session.ephemeral_server_pubkey
				&& stored.server_pubkey == ark_info.server_pubkey && stored.funding_vout == vout,
				"stored board does not match the approved funding");
			let vtxo = stored.params().check()?.build_vtxo(stored.exit_sig)?;
			let pending = pending_stored_board(&stored, vtxo.id());
			persist(BoardProtection::Cosigned)?;
			let mut checkpoint = self.read_checkpoint::<action::Board>(&id, guard).await?;
			checkpoint.create(self, action::Board {
				id, vtxo_id: vtxo.id(), progress: action::Progress::Broadcasting,
				recovery: BoardRecovery::Pending,
			}).await?;
			if let Err(e) = self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone).await {
				warn!("Initial board drive failed, sync will retry: {e:#}");
			}
			return Ok(pending);
		}

		// Cosign and vtxo construction need the user keypair (and the funding
		// PSBT came from the on-chain wallet), neither of which the action can
		// reach. Do them here, then hand the rest of the lifecycle (store +
		// broadcast + confirm + register) to a crash-safe wallet action.
		let (vtxo, registration) = match funding.session {
			Some(ref session) => {
				let unchecked = UncheckedBoardParams {
					user_pubkey: user_keypair.public_key(),
					server_pubkey: ark_info.server_pubkey,
					ephemeral_server_pubkey: session.ephemeral_server_pubkey,
					expiry_height,
					exit_delta: ark_info.vtxo_exit_delta,
					vtxo_amount,
					unsigned_funding_tx: board_psbt.unsigned_tx.clone(),
					funding_vout: vout,
				};
				let (vtxo, exit_sig, cosign_attestation) = cosign_board(
					&mut srv, &unchecked, &user_keypair, &session.server_pub_nonce,
					|| persist(BoardProtection::CosignStarted),
				).await?;
				(vtxo, Some((unchecked, exit_sig, cosign_attestation)))
			},
			None => {
				let builder = board::BoardBuilder::new(
					funding.user_pubkey, expiry_height, ark_info.server_pubkey, ark_info.vtxo_exit_delta,
				).context("invalid board parameters")?
					.set_funding_details(amount, fee, utxo)
					.context("error setting funding details for board")?
					.generate_user_nonces();

				#[allow(deprecated)]
				let cosign_resp = srv.client.request_board_cosign(protos::BoardCosignRequest {
					amount: amount.to_sat(),
					utxo: bitcoin::consensus::serialize(&utxo), //TODO(stevenroose) change to own
					expiry_height: expiry_height.into(),
					user_pubkey: user_keypair.public_key().serialize().to_vec(),
					pub_nonce: builder.user_pub_nonce().serialize().to_vec(),
					funding_tx: bitcoin::consensus::serialize(&board_psbt.unsigned_tx),
				}).await.context("error requesting board cosign")?
					.into_inner().try_into().context("invalid cosign response from server")?;

				ensure!(builder.verify_cosign_response(&cosign_resp),
					"invalid board cosignature received from server",
				);
				(builder.build_vtxo(&cosign_resp, &user_keypair)?, None)
			},
		};

		let onchain_fee = board_psbt.fee()?;
		let movement_id = self.inner.movements.get_or_create_movement_with_action(
			Subsystem::BOARD,
			BoardMovement::Board.to_string(),
			&id,
			MovementUpdate::new()
				.intended_balance(amount.to_signed()?)
				.effective_balance(vtxo.amount().to_signed()?)
				.fee(fee)
				.produced_vtxo(&vtxo)
				.metadata(BoardMovement::metadata(utxo, onchain_fee)),
		).await?;

		let vtxo_id = vtxo.id();
		// The board amount net of the board fee, i.e. the vtxo value. This is
		// what `PendingBoard` has always reported (not the gross funding output).
		let vtxo_amount = vtxo.amount();

		let pending = PendingBoard {
			funding_tx: board_psbt.unsigned_tx.clone(),
			vtxos: vec![vtxo_id],
			amount: vtxo_amount,
			movement_id,
		};

		// Persist the checkpoint before any vtxo lock so a crash between here and
		// `drive_checkpoint` leaves something to resume (the action stores the
		// vtxo and broadcasts), rather than an orphaned lock.
		//
		// The checkpoint is durable, so the board is accepted: sync will drive it
		// to completion. The initial drive is best-effort, so don't propagate its
		// error (a retry would fund a duplicate board).
		let drive = match registration {
			Some((unchecked, exit_sig, cosign_attestation)) => {
				self.inner.db.store_board(&StoredBoard {
					action_id: id.clone(),
					funding_psbt: board_psbt,
					movement_id,
					user_pubkey: unchecked.user_pubkey,
					server_pubkey: unchecked.server_pubkey,
					ephemeral_server_pubkey: unchecked.ephemeral_server_pubkey,
					expiry_height: unchecked.expiry_height,
					exit_delta: unchecked.exit_delta,
					vtxo_amount: unchecked.vtxo_amount,
					funding_vout: unchecked.funding_vout,
					exit_sig,
					cosign_attestation,
					required_confirmations,
				}).await?;
				persist(BoardProtection::Cosigned)?;
				let board = action::Board {
					id: id.clone(),
					vtxo_id,
					progress: action::Progress::Broadcasting,
					recovery: BoardRecovery::Pending,
				};
				let mut checkpoint = self.read_checkpoint::<action::Board>(&id, guard).await?;
				checkpoint.create(self, board).await?;
				self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone).await
			},
			None => {
				// `Broadcasting` broadcasts only a finalised proposal, so boards bark won't
				// send start here too. `funding_tx` is never written: it exists to read
				// checkpoints from before `funding_psbt`, which a bark that predates it cannot
				// read in turn.
				let board = BoardLegacy {
					id: id.clone(),
					funding_tx: None,
					funding_psbt: Some(board_psbt),
					vtxo_id,
					amount: vtxo_amount,
					movement_id,
					required_confirmations,
					recovery: BoardRecovery::Pending,
					progress: Progress::Broadcasting { signed_vtxo: vtxo },
				};
				persist(BoardProtection::Cosigned)?;
				let mut checkpoint = self.read_checkpoint::<BoardLegacy>(&id, guard).await?;
				checkpoint.create(self, board).await?;
				self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone).await
			},
		};
		match drive {
			Ok(()) => info!("Board accepted"),
			Err(e) => warn!("Initial board drive failed, sync will retry: {:#}", e),
		}
		Ok(pending)
	}
}

struct BoardFunding {
	amount: Amount,
	fee: Amount,
	vtxo_amount: Amount,
	utxo: OutPoint,
}

pub(crate) fn validate_legacy_board_exit_proof(
	proof: &Vtxo<Full>, tx: &bitcoin::Transaction, pin: PublicKey,
) -> anyhow::Result<()> {
	proof.validate(tx)?;
	board::BoardBuilder::new_from_vtxo(proof, tx, pin)?;
	Ok(())
}

fn pending_stored_board(stored: &StoredBoard, id: ark::VtxoId) -> PendingBoard {
	PendingBoard {
		funding_tx: stored.funding_psbt.unsigned_tx.clone(),
		vtxos: vec![id],
		amount: stored.vtxo_amount,
		movement_id: stored.movement_id,
	}
}

/// Invert both fee floors. For the ppm fee rounded up, a gross amount
/// must satisfy `gross * (1 - ppm) >= net + base_fee`.
fn minimum_gross_with_fees(net: Amount, fees: &BoardFees) -> Option<Amount> {
	let scale = 1_000_000u128;
	let keep = scale.checked_sub(fees.ppm.0.into()).filter(|keep| *keep > 0)?;
	let net_and_base = u128::from(net.checked_add(fees.base_fee)?.to_sat());
	let proportional = u64::try_from((net_and_base * scale).div_ceil(keep)).ok()?;
	Some(Amount::from_sat(proportional).max(net.checked_add(fees.min_fee)?))
}

fn checked_board_funding(
	psbt: &Psbt, funding: &BoardFundingSession, ark_info: &ArkInfo,
) -> anyhow::Result<BoardFunding> {
	Wallet::validate_board_funding_inputs(psbt)?;
	let expected_script = match &funding.session {
		Some(session) => funding_script_pubkey(
			funding.user_pubkey, ark_info.server_pubkey, session.ephemeral_server_pubkey, funding.expiry_height,
		),
		None => board::BoardBuilder::new(
			funding.user_pubkey, funding.expiry_height, ark_info.server_pubkey, ark_info.vtxo_exit_delta,
		).context("invalid board parameters")?.funding_script_pubkey(),
	};
	ensure!(expected_script == funding.address().script_pubkey(),
		"board funding address does not match the original terms");
	// Locate the board output by script-pubkey rather than a fixed vout: a tx
	// built elsewhere orders its outputs freely. Ours puts it at vout 0. Paying
	// the script twice is refused rather than resolved to the first match, which
	// would board one output and leave the other tracked by nothing.
	let mut board_outputs = psbt.unsigned_tx.output.iter().enumerate()
		.filter(|(_, o)| o.script_pubkey == expected_script);
	let (vout, board_output) = board_outputs.next()
		.context("PSBT output does not pay to the expected board funding address")?;
	ensure!(board_outputs.next().is_none(),
		"PSBT pays to the board funding address more than once",
	);
	let vout = u32::try_from(vout).context("board output index out of range")?;

	let amount = board_output.value;
	let min_amount = funding.minimum_gross_amount(ark_info)
		.context("the board fee schedule leaves no fundable amount")?;
	ensure!(amount >= min_amount,
		"board amount of {amount} is less than minimum board amount required by server ({min_amount})");
	let fee = ark_info.fees.board.calculate(amount).context("fee overflowed")?;
	let vtxo_amount = validate_and_subtract_fee(amount, fee)?;
	if funding.session.is_some() {
		if let Some(max) = ark_info.max_board_amount.into_iter().chain(ark_info.max_vtxo_amount).min() {
			ensure!(vtxo_amount <= max, "board VTXO amount of {vtxo_amount} exceeds the server maximum of {max}");
		}
	}
	ensure!(vtxo_amount >= P2TR_DUST, "board VTXO of {vtxo_amount} after the board fee is below dust");
	let utxo = OutPoint::new(psbt.unsigned_tx.compute_txid(), vout);

	// A non-segwit input gains a scriptSig when signed, which changes the
	// txid the exit tx spends.
	for (i, (input, txin)) in psbt.inputs.iter().zip(&psbt.unsigned_tx.input).enumerate() {
		let prev_vout = usize::try_from(txin.previous_output.vout)
			.context("funding input vout out of range")?;
		let script = match (&input.witness_utxo, &input.non_witness_utxo) {
			(Some(utxo), _) => Some(&utxo.script_pubkey),
			(None, Some(prev_tx)) => prev_tx.output.get(prev_vout).map(|o| &o.script_pubkey),
			(None, None) => None,
		};
		let script = script.with_context(|| format!(
			"funding tx input {i} has no previous output in the PSBT",
		))?;
		ensure!(script.is_witness_program(), "funding tx input {i} isn't native segwit");
	}
	Ok(BoardFunding { amount, fee, vtxo_amount, utxo })
}

/// Ask the server to cosign a board through the board service, and check the
/// exit signature it returns.
async fn cosign_board(
	srv: &mut ServerConnection,
	unchecked: &UncheckedBoardParams,
	user_keypair: &Keypair,
	server_pub_nonce: &musig::PublicNonce,
	persist_started: impl FnOnce() -> anyhow::Result<()> + Send,
) -> anyhow::Result<(Vtxo<Full>, schnorr::Signature, Vec<u8>)> {
	let params = unchecked.clone().check().context("invalid board parameters")?;
	let (user_pub_nonce, user_partial_sig) = params.user_sign(user_keypair, server_pub_nonce)?;
	let request = protos::board_server::CosignBoardRequest {
		board: Some(unchecked.into()),
		unsigned_funding_tx: bitcoin::consensus::serialize(&unchecked.unsigned_funding_tx),
		user_pub_nonce: user_pub_nonce.serialize().to_vec(),
		user_partial_sig: user_partial_sig.serialize().to_vec(),
	};
	persist_started()?;
	let resp = srv.board_client.cosign_board(request).await
		.context("error requesting board cosign")?.into_inner();

	let exit_sig = schnorr::Signature::from_bytes(&resp.exit_sig)
		.context("invalid exit signature from server")?;
	ensure!(resp.cosign_attestation.len() <= MAX_BOARD_COSIGN_ATTESTATION_SIZE,
		"cosign attestation from server is larger than {} bytes", MAX_BOARD_COSIGN_ATTESTATION_SIZE,
	);
	let vtxo = params.build_vtxo(exit_sig).context("invalid exit signature from server")?;
	Ok((vtxo, exit_sig, resp.cosign_attestation))
}


#[cfg(test)]
mod tests {
	use super::*;
	use ark::fees::PpmFeeRate;

	#[cfg(feature = "sqlite")]
	#[tokio::test]
	async fn board_exit_proof_is_absent_before_server_identity_is_known() {
		let (wallet, _conn) = Wallet::offline_for_test().await;
		let vectors = &ark::test_util::VTXO_VECTORS;
		assert!(wallet.properties().await.unwrap().server_pubkey.is_none());
		let proof = wallet.board_exit_proof(
			vectors.board_vtxo.chain_anchor(), &vectors.anchor_tx, 0,
		).await.unwrap();
		assert!(proof.is_none());
	}

	#[test]
	fn board_minimum_uses_the_exact_rounded_fee() {
		let net = Amount::from_sat(1_001);
		let mut fees = BoardFees {
			min_fee: Amount::from_sat(7),
			base_fee: Amount::from_sat(11),
			ppm: PpmFeeRate(12_345),
		};
		for min_fee in [7, 70] {
			fees.min_fee = Amount::from_sat(min_fee);
			let gross = minimum_gross_with_fees(net, &fees).unwrap();
			assert_eq!(gross - fees.calculate(gross).unwrap(), net);
			let below = gross - Amount::ONE_SAT;
			assert!(below - fees.calculate(below).unwrap() < net);
		}
		fees.ppm = PpmFeeRate(1_000_000);
		assert_eq!(minimum_gross_with_fees(net, &fees), None);
	}
}
