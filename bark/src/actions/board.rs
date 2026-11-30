//! Board wallet action.
//!
//! Boarding moves on-chain BTC into the Ark/VTXO world. Server cosign and
//! vtxo construction need the user keypair and the on-chain wallet, neither of
//! which is reachable from [`WalletAction::advance`], so those happen
//! synchronously in [`crate::Wallet::board_psbt`]. This action takes over at the
//! first point funds become committed (broadcast) and owns the durable part of
//! the lifecycle: broadcast -> confirm -> register. The embedding wallet can
//! authorize a near-expiry exit through its fixed maintenance pass.
//! Identity (the funding tx, `id`, `vtxo_id`, `amount`,
//! `movement_id`) lives on [`Board`] as top-level fields; the mutable bit is the
//! [`Progress`] enum.

use anyhow::Context;
use bitcoin::{Amount, OutPoint, Psbt, SignedAmount, Transaction, Txid};
use log::{error, info, warn};

use ark::{ProtocolEncoding, Vtxo};
use ark::vtxo::{Full, VtxoId};
use bitcoin_ext::{BlockHeight, TxStatus};
use server_rpc::{ServerConnection, protos};

use crate::Wallet;
use crate::actions::{
	Advance, AdvanceError, IntoAdvanceResult, WalletAction, WalletActionCheckpoint, WalletActionId,
};
use crate::chain::BroadcastError;
use crate::exit::ExitStateKind;
use crate::movement::{MovementId, MovementStatus};
use crate::movement::update::MovementUpdate;
use crate::vtxo::{VtxoLockHolder, VtxoState, VtxoStateKind};

mod protection;
pub use self::protection::{BoardExitAssessment, BoardExitCandidate, BoardExitTerms};

/// Whether every input has a final witness or scriptSig.
///
/// [Psbt::extract_tx] fills missing witnesses with empty ones rather than failing,
/// so finalisation has to be checked before extracting.
pub(crate) fn psbt_is_finalized(psbt: &Psbt) -> bool {
	psbt.inputs.iter().all(|i| i.final_script_sig.is_some() || i.final_script_witness.is_some())
}

/// An in-flight board, persisted as a single checkpoint row and driven across
/// crashes by the executor.
///
/// The funding transaction is carried so (re-)broadcast is re-drivable without the
/// on-chain wallet, which isn't available inside `advance`. It sits in `funding_tx`
/// or `funding_psbt`, exactly one of which is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Board {
	// Immutable state:
	pub id: WalletActionId,
	/// The funding transaction of a board checkpointed before `funding_psbt`
	/// existed. Read, never written: a transaction records its inputs' outpoints but
	/// not their values, so the `witness_utxo` a PSBT needs cannot be recovered.
	/// Always finalised, those boards having been broadcast on creation.
	#[serde(default, skip_serializing_if = "Option::is_none",
		with = "bitcoin_ext::serde::encodable::opt")]
	pub funding_tx: Option<Transaction>,
	/// The funding proposal. Broadcast once finalised, watched for until then.
	#[serde(default, skip_serializing_if = "Option::is_none",
		with = "bitcoin_ext::serde::psbt::opt")]
	pub funding_psbt: Option<Psbt>,
	/// The board vtxo produced by the cosign, built before this checkpoint
	/// exists. The full vtxo is reloaded from the db when needed.
	pub vtxo_id: VtxoId,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub amount: Amount,
	/// Created up front in `board_psbt` so re-driving never duplicates a movement.
	pub movement_id: MovementId,
	/// Trusted registration threshold at Keychat funding acceptance. Older
	/// checkpoints have no such fact and can still register cooperatively.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub(crate) required_confirmations: Option<u32>,

	// Mutable state:
	pub progress: Progress,
	#[serde(default, skip_serializing_if = "BoardRecovery::is_pending")]
	pub(crate) recovery: BoardRecovery,
}

/// Typed outcome of the fixed maintenance pass's attempted registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoardRegistrationFailure {
	ServerUnavailable,
	ServerRejected,
	/// The attempt did not establish registration or a recognized response.
	RegistrationUnconfirmed,
}

/// Stored independently of the phase so old checkpoints still deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) enum BoardRecovery {
	#[default]
	Pending,
	Registering { attempt: u64 },
	RegistrationFailed { attempt: u64, failure: BoardRegistrationFailure },
	ExitSelected { failure: BoardRegistrationFailure },
	Registered,
}

impl BoardRecovery {
	fn is_pending(&self) -> bool { *self == Self::Pending }
}

impl Board {
	pub fn id(&self) -> WalletActionId {
		self.id.clone()
	}

	/// The funding transaction, signed or not. For inspection only; broadcasting
	/// goes through [Board::to_broadcast].
	pub fn funding(&self) -> anyhow::Result<&Transaction> {
		self.funding_tx.as_ref()
			.or(self.funding_psbt.as_ref().map(|psbt| &psbt.unsigned_tx))
			.context("board checkpoint has no funding transaction")
	}

	/// The funding txid, which the board cosign commits to and is therefore fixed
	/// before the signatures exist.
	pub fn funding_txid(&self) -> anyhow::Result<Txid> {
		Ok(self.funding()?.compute_txid())
	}

	/// The funding transaction, but only if we hold the signatures for it. The only
	/// route from a [Board] to the chain source.
	pub fn to_broadcast(&self) -> anyhow::Result<Option<Transaction>> {
		if let Some(tx) = &self.funding_tx {
			return Ok(Some(tx.clone()));
		}
		let psbt = self.funding_psbt.as_ref()
			.context("board checkpoint has no funding transaction")?;
		if !psbt_is_finalized(psbt) {
			return Ok(None);
		}
		// `extract_tx` fee-checks, so it needs each input's value; a stored proposal
		// always carries `witness_utxo`.
		Ok(Some(psbt.clone().extract_tx().context("failed to extract board funding tx")?))
	}
}

/// The phases of an in-flight board.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Progress {
	/// Vtxo cosigned and built but not yet persisted, and the funding tx not yet
	/// seen on the network. Store the vtxo (locked under the action id), broadcast
	/// the funding tx if it is ours to broadcast, and stay here until it shows up.
	/// Carries the signed vtxo because it isn't in the vtxo table until this step
	/// stores it.
	Broadcasting {
		#[serde(with = "ark::encode::serde")]
		signed_vtxo: Vtxo<Full>,
	},
	/// Funding tx seen in the mempool or a block. Each pass waits for
	/// `required_board_confirmations` and tries cooperative registration. Paid
	/// exits require a separate decision from the embedding wallet.
	Confirming {
		/// Most recent reason the board parked without progress, for
		/// diagnostics.
		last_park_error: Option<String>,
	},
}

/// Stable action id derived from the funding outpoint. Known before broadcast
/// and unique because a given funding output can only board once.
///
/// Uses `.` rather than the `txid:vout` colon since action ids double as lock
/// keys, which only permit ASCII alphanumerics, `-`, `_` and `.`.
pub(crate) fn board_action_id(utxo: OutPoint) -> WalletActionId {
	format!("board.{}.{}", utxo.txid, utxo.vout)
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl WalletAction for Board {
	fn id(&self) -> WalletActionId { Board::id(self) }

	fn from_checkpoint(checkpoint: WalletActionCheckpoint) -> Option<Self> {
		checkpoint.into_board()
	}

	async fn advance(self, wallet: &Wallet) -> Result<Advance<Self>, AdvanceError> {
		match self.progress {
			Progress::Broadcasting { ref signed_vtxo } => {
				match run_broadcast(wallet, &self, signed_vtxo).await? {
					BroadcastOutcome::Seen => {
						record_funding_tx(wallet, &self).await;
						Ok(Advance::Next(Board {
							progress: Progress::Confirming { last_park_error: None },
							..self
						}))
					},
					BroadcastOutcome::Conflicted => fail_dead_board(wallet, &self).await,
					// Not on the network yet, so there is nothing to confirm.
					BroadcastOutcome::Waiting =>
						Ok(Advance::Park { state: self, wake_after: None, error: None }),
				}
			},
			Progress::Confirming { .. } => run_confirm(wallet, self).await,
		}
	}

	/// The board VTXO once its funding transaction has been seen on the
	/// network; nothing has moved before that.
	fn pending_balance_vtxo_ids(&self) -> Vec<VtxoId> {
		match &self.progress {
			Progress::Broadcasting { .. } => Vec::new(),
			Progress::Confirming { .. } => vec![self.vtxo_id],
		}
	}

	/// The funding tx may already be on-chain by the time the action
	/// runs, so we can never safely fail-and-release. Registration
	/// failures are handled inline in `Confirming` (kept retrying, vtxo
	/// left Locked), so the only abort that reaches here is a checkpoint
	/// without a funding transaction, which no re-drive can heal. Park
	/// with the reason, so the caller hears it and the checkpoint shows
	/// why the board is stuck. Keep `Broadcasting` so its `signed_vtxo`
	/// survives for the next drive.
	async fn on_abort(self, _wallet: &Wallet, error: anyhow::Error) -> Advance<Self> {
		let progress = match self.progress {
			broadcasting @ Progress::Broadcasting { .. } => broadcasting,
			Progress::Confirming { .. } => Progress::Confirming {
				last_park_error: Some(format!("{:#}", error)),
			},
		};
		Advance::Park {
			state: Board { progress, ..self },
			wake_after: None,
			error: Some(error),
		}
	}
}

/// Store the funding tx in the onchain wallet now that it is on the network,
/// like `OnchainWallet::drain` does for its own spends: a sync can lag the
/// mempool, and until one sees the spend the wallet would hand the funding
/// inputs to the next transaction.
async fn record_funding_tx(wallet: &Wallet, board: &Board) {
	let Some(onchain) = wallet.inner.onchain.as_ref() else { return };
	match board.to_broadcast() {
		Ok(Some(tx)) => {
			if let Err(e) = onchain.write().await.register_tx(&tx).await {
				warn!("Failed to record board {} funding tx in the onchain wallet: {:#}",
					board.id, e,
				);
			}
		},
		Ok(None) => {},
		Err(e) => warn!("Board {} has no funding tx to record: {:#}", board.id, e),
	}
}

/// What a `Broadcasting` pass established about the funding tx.
enum BroadcastOutcome {
	/// In the mempool or a block.
	Seen,
	/// A funding input is spent by a confirmed tx, so it can never confirm.
	Conflicted,
	/// Absent, but still able to arrive.
	Waiting,
}

/// Store the cosigned vtxo locked under the action and get the funding tx onto the
/// network if we hold its signatures. Both steps are idempotent: the store no-ops if
/// the vtxo exists, and a tx already on the network is not pushed again.
async fn run_broadcast(
	wallet: &Wallet,
	board: &Board,
	signed_vtxo: &Vtxo<Full>,
) -> Result<BroadcastOutcome, AdvanceError> {
	validate_broadcast_proof(wallet, board, signed_vtxo).await?;
	// The server doesn't know this vtxo until `register_board`, so skip the
	// recovery-mailbox post `store_locked_vtxos` would do (it would fail the
	// mailbox FK to `vtxo`); `register_board` posts it once accepted.
	wallet.store_vtxos(
		[signed_vtxo],
		&VtxoState::Locked {
			holder: Some(crate::vtxo::VtxoLockHolder::Movement { id: board.movement_id }),
		},
	).await.retry()?;

	// A checkpoint without a funding transaction can't be fixed by trying again.
	let funding_txid = board.funding_txid().abort()?;

	// Leave on a positive "already on-chain" signal only. A not-yet-broadcast
	// funding tx is unknown to the chain source, and some backends report that by
	// erroring rather than returning `NotFound`, so treat anything but a
	// confirmed/mempool hit as "still needs broadcasting".
	if matches!(
		wallet.inner.chain.tx_status(funding_txid).await,
		Ok(TxStatus::Mempool) | Ok(TxStatus::Confirmed(_)),
	) {
		return Ok(BroadcastOutcome::Seen);
	}

	// Classify before pushing, the probe doubling as the push: a push that fails on a
	// spent input is retried rather than fatal, so classifying afterwards would never
	// reach the teardown. Only valid while the funding tx is absent, since a
	// confirmed one spends its own inputs.
	match funding_conflict(wallet, board, signed_vtxo.expiry_height()).await? {
		// A confirmed funding tx spends its own inputs, which reads as a conflict, and
		// the probe above cannot rule that out when the chain source errors. Write the
		// board off on a positive "absent" answer only.
		FundingConflict::Fatal => match wallet.inner.chain.tx_status(funding_txid).await {
			Ok(TxStatus::Mempool) | Ok(TxStatus::Confirmed(_)) => Ok(BroadcastOutcome::Seen),
			Ok(TxStatus::NotFound) => Ok(BroadcastOutcome::Conflicted),
			Err(_) => Ok(BroadcastOutcome::Waiting),
		},
		// The probe pushed it for us.
		FundingConflict::None => {
			info!("Board {} funding tx broadcasted", board.id);
			Ok(BroadcastOutcome::Seen)
		},
		FundingConflict::Undecided(reason) => {
			info!("Board {} funding tx not on the network yet: {}", board.id, reason);
			Ok(BroadcastOutcome::Waiting)
		},
	}
}

/// Drive the ordinary cooperative board flow. The fixed maintenance pass owns
/// registration in the early-exit window for boards with saved opening terms.
async fn run_confirm(wallet: &Wallet, board: Board) -> Result<Advance<Board>, AdvanceError> {
	if board.recovery == BoardRecovery::Registered {
		finish_registration(wallet, &board).await.retry()?;
		return Ok(Advance::Done);
	}
	let vtxo = wallet.get_vtxo_by_id(board.vtxo_id).await.retry()?;
	let legacy_salvage = !wallet.inner.externally_managed_board_exits && board.required_confirmations.is_none();

	if vtxo.state.kind() == VtxoStateKind::Exited {
		wallet.inner.movements.finish_movement(board.movement_id, MovementStatus::Failed).await
			.context("failed to finalize exited board movement").retry()?;
		return Ok(Advance::Done);
	}

	if !legacy_salvage && wallet.inner.db.get_exit_vtxo_entry(&board.vtxo_id).await.retry()?
		.is_some_and(|exit| exit.state.kind() != ExitStateKind::Canceled)
	{
		// Keep the onboarding and exit movements linked even if the first
		// exit start was interrupted just after writing its checkpoint.
		record_board_exit(wallet, &board).await.retry()?;
		return Ok(park(board, None));
	}
	if matches!(board.recovery, BoardRecovery::ExitSelected { .. }) {
		return Ok(park(board, None));
	}

	// A previous drive marked a funding conflict before finishing the movement.
	if vtxo.state.kind() == VtxoStateKind::Spent {
		wallet.inner.movements.finish_movement_with_update(
			board.movement_id, MovementStatus::Failed,
			MovementUpdate::new().effective_balance(SignedAmount::ZERO),
		).await.context("failed to finalize double-spent board movement").retry()?;
		return Ok(Advance::Done);
	}

	let current_height = wallet.inner.chain.tip().await.retry()?;
	let funding_txid = board.funding_txid().abort()?;
	let confs = match wallet.inner.chain.tx_status(funding_txid).await {
		Ok(TxStatus::Confirmed(block_ref)) => confirmations(current_height, block_ref.height),
		Ok(TxStatus::Mempool) => Some(0),
		Ok(TxStatus::NotFound) => {
			let proof = wallet.get_full_vtxo(board.vtxo_id).await.retry()?;
			validate_broadcast_proof(wallet, &board, &proof).await?;
			match funding_conflict(wallet, &board, proof.expiry_height()).await? {
				FundingConflict::Fatal => return fail_dead_board(wallet, &board).await,
				FundingConflict::Undecided(reason) => return Ok(park(board, Some(reason))),
				FundingConflict::None => Some(0),
			}
		},
		Err(_) => None,
	};

	let maintenance_due = board.required_confirmations.is_some_and(|required| {
		confs.is_some_and(|count| count >= required.max(1))
			&& protection::within_exit_window(
				wallet.config(), &vtxo.vtxo, current_height, wallet.inner.externally_managed_board_exits,
			)
	});
	if maintenance_due || (confs.is_none() && !legacy_salvage) {
		return Ok(park(board, None));
	}

	let (mut server, info) = wallet.require_server().await.retry()?;
	let mut last_park_error = None;
	if confs.is_some_and(|count| count as usize >= info.required_board_confirmations) {
		let proof = wallet.get_full_vtxo(board.vtxo_id).await.retry()?;
		match register_rpc(&mut server, &proof).await {
			Ok(()) => {
				return Ok(Advance::Next(Board { recovery: BoardRecovery::Registered, ..board }));
			},
			Err(error) => {
				warn!("Failed to register board {}: {error:#}", board.id);
				last_park_error = Some(error.to_string());
			},
		}
	}

	if legacy_salvage && vtxo.expiry_height() <= current_height + wallet.config().vtxo_exit_margin {
		if !wallet.exit_mgr().is_exiting(vtxo.id()).await {
			warn!("Board {} nears expiry before registration, marking its VTXO for exit", board.id);
			wallet.inner.exit.start_exit_for_vtxos(&[vtxo.vtxo]).await.retry()?;
		}
		record_board_exit(wallet, &board).await.retry()?;
	}
	Ok(park(board, last_park_error))
}

fn confirmations(tip: BlockHeight, confirmed_at: BlockHeight) -> Option<u32> {
	tip.checked_blocks_since(confirmed_at)?.checked_add(1)
}

fn park(board: Board, last_park_error: Option<String>) -> Advance<Board> {
	Advance::Park {
		state: Board { progress: Progress::Confirming { last_park_error }, ..board },
		wake_after: None,
		error: None,
	}
}

async fn record_board_exit(wallet: &Wallet, board: &Board) -> anyhow::Result<()> {
	wallet.inner.movements.update_movement(
		board.movement_id, MovementUpdate::new().exited_vtxo(board.vtxo_id),
	).await.context("failed to record board exit on movement")
}

async fn validate_broadcast_proof(
	wallet: &Wallet, board: &Board, proof: &Vtxo<Full>,
) -> Result<(), AdvanceError> {
	let pin = wallet.properties().await.retry()?.server_pubkey
		.context("board server identity is missing").retry()?;
	if proof.id() != board.vtxo_id || board_action_id(proof.chain_anchor()) != board.id {
		return Err(AdvanceError::Retry(anyhow::anyhow!(
			"board exit evidence does not match the funding action",
		)));
	}
	crate::board::validate_board_exit_proof(proof, board.funding().retry()?, pin).retry()
}

async fn register_rpc(server: &mut ServerConnection, proof: &Vtxo<Full>) -> Result<(), tonic::Status> {
	server.client.register_board_vtxo(protos::BoardVtxoRequest {
		board_vtxo: proof.serialize(),
	}).await?;
	Ok(())
}

/// Persist acceptance before the local unlock. A storage or mailbox failure
/// after acceptance must never be mistaken for a refused registration.
async fn record_registration(wallet: &Wallet, mut board: Board) -> anyhow::Result<()> {
	board.recovery = BoardRecovery::Registered;
	wallet.store_board_checkpoint(&board).await?;
	finish_registration(wallet, &board).await
}

async fn finish_registration(wallet: &Wallet, board: &Board) -> anyhow::Result<()> {
	wallet.unlock_vtxos(
		[board.vtxo_id], Some(VtxoLockHolder::Movement { id: board.movement_id }),
	).await?;

	wallet.inner.movements.finish_movement(board.movement_id, MovementStatus::Successful).await
		.context("failed to finalize board movement")?;

	// The server's board row now exists, so the recovery mailbox can reference it.
	if let Err(error) = wallet.post_recovery_vtxo_ids([board.vtxo_id]).await {
		error!("Failed to post board recovery VTXO ID: {error:#}");
	}

	info!("Registered board {}", board.vtxo_id);
	Ok(())
}

/// How the board funding tx fares after being dropped from the mempool.
enum FundingConflict {
	/// Nothing conflicts: the re-broadcast probe put the funding tx back into
	/// the mempool.
	None,
	/// The outcome is still open (a parent tx isn't visible yet, a competing
	/// unconfirmed spend is in the way, or the node rejected the re-broadcast
	/// transiently), so the funding tx may still confirm. Carries the park
	/// reason.
	Undecided(String),
	/// A funding input was spent by a confirmed conflicting tx, so the funding
	/// tx can never confirm: the board is dead.
	Fatal,
}

/// Classify the board funding tx after it dropped out of the mempool, without
/// scanning the chain (a full block scan from the vtxo's creation height is
/// prohibitively slow against Bitcoin Core).
///
/// First confirm every funding input's parent tx is visible on-chain or in the
/// mempool. A missing parent is not fatal: an evicted ancestor can re-enter the
/// mempool once a cluster/package limit clears, so we park and wait. An input
/// whose parent is confirmed is then checked for a confirmed spend, which the
/// funding tx can never outrace. Finally, re-broadcasting the funding tx reveals
/// whether its inputs are still spendable: a `missing or spent inputs` rejection
/// means a confirmed conflict consumed one of them and the board is dead. Any
/// other rejection (a competing unconfirmed spend, an RBF fee shortfall, or a
/// transient node error) leaves the outcome open, so we park. A chain source
/// error on either probe is likewise left open rather than propagated: it says
/// nothing about the funding tx itself.
async fn funding_conflict(
	wallet: &Wallet,
	board: &Board,
	expiry: BlockHeight,
) -> Result<FundingConflict, AdvanceError> {
	for input in &board.funding().abort()?.input {
		let parent = input.previous_output.txid;
		match wallet.inner.chain.tx_status(parent).await {
			// The caller only reaches here while the funding tx itself is absent
			// from chain and mempool, so a confirmed spend of one of its inputs
			// belongs to another transaction and this board can never confirm.
			Ok(TxStatus::Confirmed(_)) => {
				match wallet.inner.chain.outpoint_spent_confirmed(input.previous_output).await {
					Ok(true) => return Ok(FundingConflict::Fatal),
					Ok(false) => {},
					Err(e) => return Ok(FundingConflict::Undecided(format!(
						"failed to check funding input parent tx {} for a confirmed spend: {:#}",
						parent, e,
					))),
				}
			},
			Ok(TxStatus::Mempool) => {},
			Ok(TxStatus::NotFound) => return Ok(FundingConflict::Undecided(format!(
				"funding input parent tx {} not yet visible on chain", parent,
			))),
			Err(e) => return Ok(FundingConflict::Undecided(format!(
				"failed to fetch status of funding input parent tx {}: {:#}", parent, e,
			))),
		}
	}

	let Some(tx) = board.to_broadcast().abort()? else {
		// Without the signatures there is nothing to probe with: a transaction we
		// cannot complete would be rejected on its own merits and tell us nothing
		// about its inputs. No input is spent by a confirmed tx, so the outcome is
		// still open and the party holding the signatures may yet broadcast.
		return Ok(FundingConflict::Undecided("awaiting external funding broadcast".into()));
	};
	if wallet.inner.chain.tip_ref_uncached().await.retry()?.height >= expiry {
		return Ok(FundingConflict::Undecided("board funding has expired".into()));
	}
	match wallet.inner.chain.broadcast_package(std::slice::from_ref(&tx)).await {
		Ok(()) | Err(BroadcastError::AlreadyKnown) => Ok(FundingConflict::None),
		Err(BroadcastError::MissingOrSpentInputs) => Ok(FundingConflict::Fatal),
		Err(e) => Ok(FundingConflict::Undecided(
			format!("funding tx re-broadcast rejected: {}", e),
		)),
	}
}

#[cfg(test)]
mod test {
	use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness, consensus};
	use bitcoin::locktime::absolute::LockTime;
	use bitcoin::transaction::Version;

	use super::*;

	fn unsigned_tx() -> Transaction {
		Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::null(),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::MAX,
				witness: Witness::new(),
			}],
			output: vec![TxOut {
				value: Amount::from_sat(1_000_000),
				script_pubkey: ScriptBuf::new_op_return(&[0u8; 4]),
			}],
		}
	}

	/// An unfinalised PSBT for [unsigned_tx]. `witness_utxo` is set because
	/// [Psbt::extract_tx] fee-checks, so it fails without the input value.
	fn psbt() -> Psbt {
		let mut psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
		psbt.inputs[0].witness_utxo = Some(TxOut {
			value: Amount::from_sat(1_001_000),
			script_pubkey: ScriptBuf::new_op_return(&[1u8; 4]),
		});
		psbt
	}

	fn finalized_psbt() -> Psbt {
		let mut psbt = psbt();
		psbt.inputs[0].final_script_witness = Some(Witness::from_slice(&[[0u8; 64]]));
		psbt
	}

	fn board(funding_tx: Option<Transaction>, funding_psbt: Option<Psbt>) -> Board {
		Board {
			id: "board.test.0".to_string(),
			funding_tx,
			funding_psbt,
			vtxo_id: VtxoId::from(OutPoint::null()),
			amount: Amount::from_sat(1_000_000),
			movement_id: MovementId(7),
			required_confirmations: None,
			recovery: BoardRecovery::Pending,
			progress: Progress::Confirming { last_park_error: None },
		}
	}

	/// A board is broadcastable exactly when its proposal is finalised.
	#[test]
	fn broadcast_follows_psbt_finalisation() {
		let unfinalized = board(None, Some(psbt()));
		assert!(unfinalized.to_broadcast().unwrap().is_none());
		// Still knows which transaction to watch for.
		assert_eq!(unfinalized.funding_txid().unwrap(), psbt().unsigned_tx.compute_txid());

		let finalized = board(None, Some(finalized_psbt()));
		let tx = finalized.to_broadcast().unwrap().expect("finalised proposal is ours to send");
		assert_eq!(tx.compute_txid(), finalized.funding_txid().unwrap());
		assert!(!tx.input[0].witness.is_empty(), "extracted tx must carry the witness");
	}

	/// A checkpoint with neither field has no funding transaction, so it errors
	/// rather than yielding a board that can never confirm.
	#[test]
	fn board_without_funding_is_an_error() {
		let board = board(None, None);
		assert!(board.funding().is_err());
		assert!(board.funding_txid().is_err());
		assert!(board.to_broadcast().is_err());
	}

	/// A checkpoint predating `funding_psbt` stays readable and re-broadcastable.
	#[test]
	fn legacy_funding_tx_is_read_and_broadcastable() {
		let tx = {
			let mut tx = unsigned_tx();
			tx.input[0].witness = Witness::from_slice(&[[0u8; 64]]);
			tx
		};
		let legacy = serde_json::json!({
			"id": "board.test.0",
			"funding_tx": consensus::encode::serialize_hex(&tx),
			"vtxo_id": VtxoId::from(OutPoint::null()),
			"amount": 1_000_000,
			"movement_id": 7,
			"progress": { "Confirming": { "last_park_error": null } },
		});
		let board: Board = serde_json::from_value(legacy).unwrap();
		assert_eq!(board.funding_tx.as_ref(), Some(&tx));
		assert_eq!(board.funding_psbt, None);
		assert_eq!(board.to_broadcast().unwrap(), Some(tx));
		assert_eq!(board.required_confirmations, None);
		assert_eq!(board.recovery, BoardRecovery::Pending);
	}

	#[test]
	fn board_opening_terms_and_exit_intent_survive_checkpoint_roundtrip() {
		let mut board = board(None, Some(finalized_psbt()));
		board.required_confirmations = Some(65_537);
		for recovery in [
			BoardRecovery::Registering { attempt: 1 },
			BoardRecovery::RegistrationFailed { attempt: 1, failure: BoardRegistrationFailure::RegistrationUnconfirmed },
			BoardRecovery::ExitSelected { failure: BoardRegistrationFailure::RegistrationUnconfirmed },
			BoardRecovery::ExitSelected { failure: BoardRegistrationFailure::ServerUnavailable },
		] {
			board.recovery = recovery;
			let restored: Board = serde_json::from_slice(&serde_json::to_vec(&board).unwrap()).unwrap();
			assert_eq!(restored, board);
		}
	}

	/// Boards are written with `funding_psbt` only, as BIP-174 hex.
	#[test]
	fn checkpoint_writes_only_funding_psbt() {
		let psbt = psbt();
		let json = serde_json::to_value(board(None, Some(psbt.clone()))).unwrap();
		assert_eq!(json["funding_psbt"], psbt.serialize_hex());
		assert!(json.get("funding_tx").is_none(), "funding_tx is never written: {json}");

		let board: Board = serde_json::from_value(json).unwrap();
		assert_eq!(board.funding_psbt, Some(psbt));
		assert_eq!(board.funding_tx, None);
	}

	/// Both on-disk shapes of a board checkpoint deserialise, into the field each
	/// names. This is what lets the two coexist without a migration: rows written
	/// while the funding transaction was a plain [Transaction] keep their `funding_tx`
	/// key, and rows written since carry `funding_psbt`.
	#[test]
	fn both_checkpoint_versions_deserialise() {
		fn payload(funding_key: &str, funding_hex: String) -> serde_json::Value {
			serde_json::json!({
				"id": "board.test.0",
				funding_key: funding_hex,
				"vtxo_id": VtxoId::from(OutPoint::null()),
				"amount": 1_000_000,
				"movement_id": 7,
				"progress": { "Confirming": { "last_park_error": null } },
			})
		}

		let tx = finalized_psbt().extract_tx().unwrap();
		let v1: Board = serde_json::from_value(
			payload("funding_tx", consensus::encode::serialize_hex(&tx)),
		).expect("a funding_tx checkpoint must still deserialise");
		assert_eq!(v1.funding_tx, Some(tx.clone()));
		assert_eq!(v1.funding_psbt, None);

		let psbt = psbt();
		let v2: Board = serde_json::from_value(
			payload("funding_psbt", psbt.serialize_hex()),
		).expect("a funding_psbt checkpoint must deserialise");
		assert_eq!(v2.funding_psbt, Some(psbt));
		assert_eq!(v2.funding_tx, None);

		// Both name the same funding transaction, so the rest of the action reads
		// them identically.
		assert_eq!(v1.funding_txid().unwrap(), v2.funding_txid().unwrap());
	}
}

/// Fail a board whose funding tx can never confirm: mark its vtxo spent and close
/// the movement out at zero. Reached from either phase, since a funding input can
/// be spent before the transaction is ever seen as well as after.
///
/// Re-entrant: a re-drive after a crash between the two writes finds the vtxo
/// already spent, which is accepted as an old state so the movement still gets
/// closed.
async fn fail_dead_board(
	wallet: &Wallet,
	board: &Board,
) -> Result<Advance<Board>, AdvanceError> {
	warn!("Board {} funding input was spent by a confirmed conflicting tx, \
		failing the board", board.id);
	wallet.inner.db.update_vtxo_state_checked(
		board.vtxo_id, VtxoState::Spent, &[VtxoStateKind::Locked, VtxoStateKind::Spent],
	).await.context("failed to mark double-spent board vtxo as spent").retry()?;
	wallet.inner.movements.finish_movement_with_update(
		board.movement_id, MovementStatus::Failed,
		MovementUpdate::new().effective_balance(SignedAmount::ZERO),
	).await.context("failed to finalize double-spent board movement").retry()?;
	Ok(Advance::Done)
}
