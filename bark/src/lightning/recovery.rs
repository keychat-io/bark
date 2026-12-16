use std::collections::{HashMap, HashSet};

use anyhow::Context;
use bitcoin::{Amount, SignedAmount};
use bitcoin_ext::{BlockDelta, BlockHeight, P2TR_DUST, TxStatus};
use log::warn;

use ark::lightning::{Bolt11InvoiceExt, PaymentHash, PaymentStatus};
use ark::{VtxoId, VtxoPolicy};

use crate::Wallet;
use crate::actions::AdvanceResultExt;
use crate::actions::lightning::pay::{self, LightningSend, check_lightning_send_payment_status};
use crate::actions::lightning::receive::{self, LightningReceive, htlc_recv_exit_safety_height};
use crate::exit::{ExitFeeEstimate, ExitStateKind};
use crate::movement::update::MovementUpdate;
use crate::movement::{Movement, MovementId, MovementStatus};
use crate::subsystem::Subsystem;
use crate::vtxo::{VtxoLockHolder, VtxoState};

const RECOVERY_METADATA: &str = "keychat_lightning_recovery";

#[derive(Debug, thiserror::Error)]
#[error("Lightning recovery terms changed; review the exit again")]
pub struct LightningRecoveryQuoteChanged;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LightningRecoveryDirection {
	Send,
	Receive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LightningRecoveryStatus {
	Eligible,
	Starting,
	ExitStarted,
}

/// Exact HTLC outputs owned by one Lightning operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightningRecovery {
	/// Legacy accepted intents lacked an authority marker; treat them conservatively.
	#[serde(default = "legacy_automatic_recovery")]
	pub automatic: bool,
	pub payment_hash: PaymentHash,
	pub direction: LightningRecoveryDirection,
	pub movement_id: MovementId,
	pub vtxo_ids: Vec<VtxoId>,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub amount: Amount,
	pub earliest_expiry_height: BlockHeight,
	pub safety_height: BlockHeight,
	/// The actual post-exit HTLC claim deadline, independent of tree expiry.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub receive_claim_deadline: Option<BlockHeight>,
	/// Set only when the original claim destination belongs to this wallet.
	#[serde(default)]
	pub wallet_owns_receive: bool,
	pub status: LightningRecoveryStatus,
	pub auto_ready: bool,
	#[serde(default)]
	pub reviewed_fee: Option<ExitFeeEstimate>,
}

fn legacy_automatic_recovery() -> bool { true }

impl LightningRecovery {
	/// Read a durable exit handoff from its original movement.
	pub fn from_movement(movement: &Movement) -> Option<Self> {
		let recovery: Self = serde_json::from_value(
			movement.metadata.get(RECOVERY_METADATA)?.clone(),
		).ok()?;
		if recovery.movement_id != movement.id
			|| Some(recovery.payment_hash) != movement.lightning_payment_hash()
			|| recovery.direction.subsystem().as_name() != movement.subsystem.name
			|| recovery.vtxo_ids.is_empty()
			|| !recovery.vtxo_ids.windows(2).all(|ids| ids[0] < ids[1])
			|| recovery.reviewed_fee.is_none()
		{
			return None;
		}
		match recovery.status {
			LightningRecoveryStatus::Starting if movement.status == MovementStatus::Pending => {
				Some(recovery)
			},
			LightningRecoveryStatus::ExitStarted if movement.status == MovementStatus::Failed => {
				let mut exited = movement.exited_vtxos.clone();
				exited.sort_unstable();
				(exited == recovery.vtxo_ids).then_some(recovery)
			},
			_ => None,
		}
	}

	fn has_same_scope(&self, reviewed: &Self) -> bool {
		self.movement_id == reviewed.movement_id
			&& self.direction == reviewed.direction
			&& self.payment_hash == reviewed.payment_hash
			&& self.vtxo_ids == reviewed.vtxo_ids
			&& self.amount == reviewed.amount
			&& self.earliest_expiry_height == reviewed.earliest_expiry_height
			&& self.safety_height == reviewed.safety_height
	}
}

impl LightningRecoveryDirection {
	fn subsystem(self) -> Subsystem {
		match self {
			Self::Send => Subsystem::LIGHTNING_SEND,
			Self::Receive => Subsystem::LIGHTNING_RECEIVE,
		}
	}

	fn action_id(self, hash: PaymentHash) -> String {
		match self {
			Self::Send => pay::ln_pay_action_id(hash),
			Self::Receive => receive::ln_recv_action_id(hash),
		}
	}
}

enum RecoveryAction {
	Send(LightningSend, pay::Htlcs),
	Receive(LightningReceive, receive::Htlcs),
}

impl RecoveryAction {
	fn from_send(send: LightningSend) -> Option<Self> {
		let pay::Progress::RevocationStuck { htlcs, .. } = &send.progress else { return None };
		let htlcs = htlcs.clone();
		Some(Self::Send(send, htlcs))
	}

	fn from_receive(receive: LightningReceive) -> Option<Self> {
		let receive::Progress::PreimageRevealed(htlcs) = &receive.progress else { return None };
		let htlcs = htlcs.clone();
		Some(Self::Receive(receive, htlcs))
	}

	fn scope(&self) -> (LightningRecoveryDirection, PaymentHash, MovementId, &[VtxoId]) {
		match self {
			Self::Send(send, htlcs) => (LightningRecoveryDirection::Send,
				send.invoice.payment_hash(), htlcs.movement_id, &htlcs.vtxo_ids),
			Self::Receive(receive, htlcs) => (LightningRecoveryDirection::Receive,
				receive.payment_hash, htlcs.movement_id, &htlcs.vtxo_ids),
		}
	}

	async fn review(
		&self, wallet: &Wallet, movement: &Movement, tip: Option<BlockHeight>,
	) -> anyhow::Result<Option<LightningRecovery>> {
		let (direction, payment_hash, movement_id, vtxo_ids) = self.scope();
		if movement.id != movement_id || movement.status != MovementStatus::Pending
			|| movement.lightning_payment_hash() != Some(payment_hash)
			|| movement.subsystem.name != direction.subsystem().as_name()
			|| !movement.exited_vtxos.is_empty()
		{
			return Ok(None);
		}

		let state_ready = match self {
			Self::Send(send, _) => {
				if wallet.inner.db.get_paid_invoice(payment_hash).await?.is_some() {
					return Ok(None);
				}
				send.revocation_confirmed
			},
			Self::Receive(receive, _) => receive.claim_recovery_due(wallet.config()),
		};
		let receive_key = match self {
			Self::Send(_, _) => None,
			Self::Receive(receive, _) => {
				ensure!(receive.payment_preimage.compute_payment_hash() == payment_hash,
					"Lightning receive preimage does not match the payment hash");
				Some(wallet.peek_keypair(receive.key_index).await?.public_key())
			},
		};

		let action_id = direction.action_id(payment_hash);
		let mut ids = vtxo_ids.to_vec();
		ids.sort_unstable();
		ensure!(!ids.is_empty() && ids.windows(2).all(|pair| pair[0] != pair[1]),
			"invalid set of Lightning recovery inputs");
		if wallet.inner.db.get_exit_vtxo_entries_by_ids(&ids).await?.into_iter()
			.any(|entry| entry.state.kind() != ExitStateKind::Canceled)
		{
			return Ok(None);
		}
		let inputs = wallet.inner.db.get_wallet_vtxos(&ids).await?;
		let mut amount = Amount::ZERO;
		let mut safety_height = BlockHeight::MAX;
		let mut earliest_expiry_height = BlockHeight::MAX;
		let mut receive_claim_deadline = None;
		let reserved = VtxoState::Locked {
			holder: Some(VtxoLockHolder::Action { id: action_id }),
		};
		let legacy_reserved = VtxoState::Locked {
			holder: Some(VtxoLockHolder::Movement { id: movement_id }),
		};
		for input in &inputs {
			if input.state != reserved && input.state != legacy_reserved {
				return Ok(None);
			}

			let exit_margin = wallet.config().vtxo_exit_margin;
			let (hash, key, htlc_expiry, receive_delta) = match input.policy() {
				VtxoPolicy::ServerHtlcSend(p) => (p.payment_hash, p.user_pubkey, p.htlc_expiry, None),
				VtxoPolicy::ServerHtlcSend_v0(p) => (p.payment_hash, p.user_pubkey, p.htlc_expiry, None),
				VtxoPolicy::ServerHtlcRecv(p) => (p.payment_hash, p.user_pubkey, p.htlc_expiry, Some(p.htlc_expiry_delta)),
				VtxoPolicy::ServerHtlcRecv_v0(p) => (p.payment_hash, p.user_pubkey, p.htlc_expiry, Some(p.htlc_expiry_delta)),
				_ => bail!("Lightning recovery input does not have an HTLC policy"),
			};
			ensure!(hash == payment_hash, "Lightning recovery input has a different payment hash");
			let htlc_safety = match (self, receive_delta) {
				(Self::Send(send, _), None) if key == send.htlc_key && htlc_expiry == send.htlc_expiry => {
					send_exit_safety_height(
						input.expiry_height(), input.exit_delta(), exit_margin,
					)?
				},
				(Self::Receive(..), Some(delta)) if Some(key) == receive_key => {
					receive_claim_deadline = Some(receive_claim_deadline
						.map_or(htlc_expiry, |prior: BlockHeight| prior.min(htlc_expiry)));
					htlc_recv_exit_safety_height(
						input.expiry_height(), input.exit_delta(), htlc_expiry, delta, wallet.config(),
					)?
				},
				_ => bail!("Lightning recovery VTXO does not match its operation"),
			};

			let tree_expiry = input.expiry_height();
			let expiry = match direction {
				LightningRecoveryDirection::Send => htlc_expiry,
				LightningRecoveryDirection::Receive => htlc_expiry.min(tree_expiry),
			};
			earliest_expiry_height = earliest_expiry_height.min(expiry);
			safety_height = safety_height.min(tree_expiry.saturating_sub(exit_margin)).min(htlc_safety);
			amount = amount.checked_add(input.amount()).context("Lightning recovery amount overflow")?;
		}
		ensure!(inputs.len() == ids.len() && amount > Amount::ZERO,
			"Lightning recovery inputs could not be loaded in full");
		if let Self::Send(send, _) = self {
			ensure!(amount == send.total_amount(), "Lightning send recovery amount changed");
		}

		let recovery = LightningRecovery {
			automatic: false,
			payment_hash,
			direction,
			movement_id,
			vtxo_ids: ids,
			amount,
			earliest_expiry_height,
			safety_height,
			receive_claim_deadline,
			wallet_owns_receive: false,
			status: LightningRecoveryStatus::Eligible,
			auto_ready: state_ready || tip.is_some_and(|tip| tip >= safety_height),
			reviewed_fee: None,
		};
		Ok(Some(recovery))
	}
}

impl Wallet {
	/// Recheck the durable receive witness and exact owned HTLCs before a
	/// background claim. Old handoffs lack the original destination evidence.
	pub async fn owns_lightning_receive_recovery(&self, recovery: &LightningRecovery)
		-> anyhow::Result<bool>
	{
		if recovery.direction != LightningRecoveryDirection::Receive
			|| recovery.status != LightningRecoveryStatus::ExitStarted
			|| !recovery.wallet_owns_receive
		{
			return Ok(false);
		}
		let Some(witness) = self.inner.db.lightning_receive_exit_witness(recovery.payment_hash).await?
		else { return Ok(false) };
		if witness.compute_payment_hash() != recovery.payment_hash {
			return Ok(false);
		}
		let inputs = self.inner.db.get_wallet_vtxos(&recovery.vtxo_ids).await?;
		if inputs.is_empty() || inputs.len() != recovery.vtxo_ids.len() {
			return Ok(false);
		}
		for input in &inputs {
			let (hash, key) = match input.policy() {
				VtxoPolicy::ServerHtlcRecv(p) => (p.payment_hash, p.user_pubkey),
				VtxoPolicy::ServerHtlcRecv_v0(p) => (p.payment_hash, p.user_pubkey),
				_ => return Ok(false),
			};
			if hash != recovery.payment_hash || self.pubkey_keypair(&key).await?.is_none() {
				return Ok(false);
			}
		}
		Ok(true)
	}

	pub(crate) async fn lightning_recovery_owner_movement(
		&self, direction: LightningRecoveryDirection, hash: PaymentHash,
	) -> anyhow::Result<Option<Movement>> {
		let action_id = direction.action_id(hash);
		let Some(id) = self.inner.db.get_movement_id_by_action(&action_id).await? else {
			return Ok(None);
		};
		Ok(Some(self.inner.db.get_movement_by_id(id).await?))
	}

	async fn lightning_recovery_action(&self, direction: LightningRecoveryDirection, hash: PaymentHash)
		-> anyhow::Result<Option<RecoveryAction>>
	{
		Ok(match direction {
			LightningRecoveryDirection::Send => {
				self.lightning_send_checkpoint(hash).await?.and_then(RecoveryAction::from_send)
			},
			LightningRecoveryDirection::Receive => {
				self.lightning_receive_checkpoint(hash).await?.and_then(RecoveryAction::from_receive)
			},
		})
	}

	/// Exact lookup for the original Lightning movement.
	pub async fn lightning_recovery(&self, movement_id: MovementId)
		-> anyhow::Result<Option<LightningRecovery>>
	{
		let movement = self.inner.db.get_movement_by_id(movement_id).await?;
		if let Some(saved) = LightningRecovery::from_movement(&movement) {
			return Ok(Some(saved));
		}
		ensure!(!movement.metadata.contains_key(RECOVERY_METADATA), "invalid Lightning recovery evidence");
		let Some(hash) = movement.lightning_payment_hash() else { return Ok(None) };
		let direction = if movement.subsystem.name == Subsystem::LIGHTNING_SEND.as_name() {
			LightningRecoveryDirection::Send
		} else if movement.subsystem.name == Subsystem::LIGHTNING_RECEIVE.as_name() {
			LightningRecoveryDirection::Receive
		} else {
			return Ok(None);
		};
		let Some(action) = self.lightning_recovery_action(direction, hash).await? else {
			return Ok(None);
		};
		if action.scope().2 != movement_id {
			return Ok(None);
		}
		let tip = self.chain().last_observed_tip().await;
		action.review(self, &movement, tip).await
	}

	/// Exact lookup from an invoice-status or receipt alias without scanning history.
	pub async fn lightning_recovery_by_hash(
		&self, direction: LightningRecoveryDirection, payment_hash: PaymentHash,
	) -> anyhow::Result<Option<LightningRecovery>> {
		if let Some(movement) = self.lightning_recovery_owner_movement(direction, payment_hash).await? {
			return self.lightning_recovery(movement.id).await;
		}
		let Some(action) = self.lightning_recovery_action(direction, payment_hash).await? else {
			return Ok(None);
		};
		self.lightning_recovery(action.scope().2).await
	}

	/// Recovery candidates drawn from live Lightning action checkpoints.
	pub async fn lightning_recoveries(&self) -> anyhow::Result<Vec<LightningRecovery>> {
		let mut candidates = Vec::new();
		for checkpoint in self.inner.db.get_all_wallet_action_checkpoints().await? {
			let action = match checkpoint {
				crate::actions::WalletActionCheckpoint::LightningSend(send) => RecoveryAction::from_send(send),
				crate::actions::WalletActionCheckpoint::LightningReceive(receive) => RecoveryAction::from_receive(receive),
				_ => None,
			};
			if let Some(action) = action {
				candidates.push(action);
			}
		}
		if candidates.is_empty() {
			return Ok(Vec::new());
		}

		let tip = self.chain().last_observed_tip().await;
		let mut recoveries = Vec::new();
		for action in candidates {
			let (_, _, movement_id, _) = action.scope();
			let movement = match self.inner.db.get_movement_by_id(movement_id).await {
				Ok(movement) => movement,
				Err(error) => {
					warn!("Unable to load Lightning recovery movement {movement_id}: {error:#}");
					continue;
				},
			};
			if let Some(saved) = LightningRecovery::from_movement(&movement) {
				recoveries.push(saved);
				continue;
			}
			match action.review(self, &movement, tip).await {
				Ok(Some(recovery)) => recoveries.push(recovery),
				Ok(None) => {},
				Err(error) => warn!("Unable to review Lightning recovery for movement {movement_id}: {error:#}"),
			}
		}
		Ok(recoveries)
	}

	/// Inputs covered by accepted recovery intents, including partial handoffs.
	pub async fn committed_lightning_recovery_ids(&self) -> anyhow::Result<Vec<VtxoId>> {
		let mut ids = Vec::new();
		for id in self.inner.db.get_starting_lightning_recovery_movement_ids().await? {
			let movement = self.inner.db.get_movement_by_id(id).await?;
			let recovery = LightningRecovery::from_movement(&movement)
				.context("invalid pending Lightning recovery evidence")?;
			ensure!(recovery.status == LightningRecoveryStatus::Starting,
				"invalid Lightning recovery intent");
			ids.extend(recovery.vtxo_ids);
		}
		ids.sort_unstable();
		ensure!(ids.windows(2).all(|pair| pair[0] != pair[1]), "overlapping Lightning recovery scopes");
		Ok(ids)
	}

	pub(crate) async fn lightning_recovery_handoff_exists(&self, movement_id: MovementId)
		-> anyhow::Result<bool>
	{
		let movement = self.inner.db.get_movement_by_id(movement_id).await?;
		if !movement.metadata.contains_key(RECOVERY_METADATA) {
			return Ok(false);
		}
		ensure!(LightningRecovery::from_movement(&movement).is_some(), "invalid Lightning recovery evidence");
		Ok(true)
	}

	/// Start the exact reviewed recovery under the originating action's lock.
	pub async fn start_lightning_recovery_exit(
		&self, reviewed: &LightningRecovery, expected_fee: &ExitFeeEstimate,
	) -> anyhow::Result<()> {
		self.start_reviewed_lightning_recovery(reviewed, expected_fee, false).await
	}

	/// Start an eligible automatic recovery, rechecking readiness under its action lock.
	pub async fn start_automatic_lightning_recovery_exit(
		&self, reviewed: &LightningRecovery, expected_fee: &ExitFeeEstimate,
	) -> anyhow::Result<()> {
		self.start_reviewed_lightning_recovery(reviewed, expected_fee, true).await
	}

	async fn start_reviewed_lightning_recovery(
		&self, reviewed: &LightningRecovery, expected_fee: &ExitFeeEstimate, automatic: bool,
	) -> anyhow::Result<()> {
		let action_id = reviewed.direction.action_id(reviewed.payment_hash);
		let _guard = self.inner.lock_manager.try_lock(&action_id).await
			.context("Lightning payment operation is already in progress")?;
		let movement = self.inner.db.get_movement_by_id(reviewed.movement_id).await?;
		if let Some(saved) = LightningRecovery::from_movement(&movement) {
			ensure!(saved.has_same_scope(reviewed), LightningRecoveryQuoteChanged);
			return self.complete_lightning_recovery(saved).await;
		}
		ensure!(!movement.metadata.contains_key(RECOVERY_METADATA), "invalid Lightning recovery evidence");

		let action = self.lightning_recovery_action(reviewed.direction, reviewed.payment_hash)
			.await?.ok_or(LightningRecoveryQuoteChanged)?;
		let tip = self.chain().tip().await.ok();
		let mut current = action.review(self, &movement, tip).await?
			.ok_or(LightningRecoveryQuoteChanged)?;
		ensure!(current.has_same_scope(reviewed), LightningRecoveryQuoteChanged);
		ensure!(!automatic || current.auto_ready, "Lightning recovery is waiting for maintenance");

		if let RecoveryAction::Send(send, htlcs) = &action {
			if let Ok(PaymentStatus::Success(preimage)) = check_lightning_send_payment_status(self, send).await {
				pay::settle_lightning_send_payment(self, send, htlcs, preimage).await.into_anyhow()?;
				self.stop_wallet_action(&action_id).await?;
				bail!("Lightning payment settled before recovery");
			}
		}

		let fee = self.estimate_emergency_exit_fee_with_funding(&current.vtxo_ids, None, None).await?;
		ensure!(&fee == expected_fee, LightningRecoveryQuoteChanged);
		ensure!(fee.fundable, "Lightning recovery exit lacks confirmed Bitcoin funding");
		ensure!(fee.claim_fee.checked_add(P2TR_DUST).is_some_and(|needed| needed <= current.amount),
			"Lightning recovery claim would leave a dust output");
		ensure!(!automatic || fee.total() < current.amount, "Lightning recovery exit is uneconomical");
		self.check_lightning_recovery_chain(&current.vtxo_ids).await?;
		self.inner.db.link_existing_movement_to_action(current.movement_id, &action_id).await?;

		current.status = LightningRecoveryStatus::Starting;
		current.automatic = automatic;
		current.reviewed_fee = Some(fee);
		let mut update = MovementUpdate::new();
		if let RecoveryAction::Receive(receive, _) = &action {
			current.wallet_owns_receive = match &receive.claim_destination {
				Some(destination) => match destination.policy().user_pubkey() {
					Some(key) => self.pubkey_keypair(&key).await?.is_some(),
					None => false,
				},
				None => true,
			};
			// Persist the exit signing witness before the handoff, so it is
			// available even if the action checkpoint is removed on restart.
			let invoice_amount = receive.invoice.get_payment_amount(None)
				.context("Lightning receive recovery invoice amount is missing")?;
			self.inner.db.record_lightning_receive_exit_witness(
				receive.payment_hash, receive.payment_preimage, &receive.invoice, invoice_amount,
			).await?;
			update = update.metadata([("payment_preimage".into(), serde_json::Value::Null)]);
		}
		update = update.metadata([(RECOVERY_METADATA.into(), serde_json::to_value(&current)?)]);
		self.inner.movements.update_movement(current.movement_id, update).await?;
		self.complete_lightning_recovery(current).await
	}

	/// Reject a known on-chain spend before committing a fresh handoff.
	async fn check_lightning_recovery_chain(&self, ids: &[VtxoId]) -> anyhow::Result<()> {
		let vtxos = self.inner.db.get_full_vtxos(ids).await?;
		let mut transactions = HashMap::new();
		let mut leaves = HashSet::new();
		for vtxo in &vtxos {
			leaves.insert(vtxo.point());
			for item in vtxo.transactions() {
				transactions.entry(item.tx.compute_txid()).or_insert(item.tx);
			}
		}
		let mut statuses = HashMap::new();
		let mut outputs_to_check = HashSet::new();
		for (txid, tx) in transactions {
			let status = self.chain().tx_status(txid).await?;
			statuses.insert(txid, status);
			// A conflicting spend can block an absent ancestor. Skip spent
			// inputs of transactions already on-chain as they consumed them.
			if status == TxStatus::NotFound {
				outputs_to_check.extend(tx.input.into_iter().map(|input| input.previous_output));
			}
		}
		outputs_to_check.extend(leaves);
		for output in outputs_to_check {
			let status = match statuses.get(&output.txid) {
				Some(status) => *status,
				None => self.chain().tx_status(output.txid).await?,
			};
			if matches!(status, TxStatus::Confirmed(_)) {
				ensure!(self.chain().confirmed_output_unspent(output).await?,
					"Lightning recovery exit output is no longer available");
			}
		}
		Ok(())
	}

	/// Continue an already approved handoff after a temporary failure or restart.
	pub async fn resume_lightning_recovery_exit(&self, reviewed: &LightningRecovery) -> anyhow::Result<()> {
		let action_id = reviewed.direction.action_id(reviewed.payment_hash);
		let _guard = self.inner.lock_manager.try_lock(&action_id).await
			.context("Lightning payment operation is already in progress")?;
		let movement = self.inner.db.get_movement_by_id(reviewed.movement_id).await?;
		let saved = LightningRecovery::from_movement(&movement)
			.context("Lightning recovery handoff is not stored")?;
		ensure!(saved.has_same_scope(reviewed), LightningRecoveryQuoteChanged);
		self.complete_lightning_recovery(saved).await
	}

	/// Caller holds the action lock. Keep the old HTLC locks through exit handoff
	/// so the VTXOs cannot become ordinary spendable outputs if broadcasting is delayed.
	async fn complete_lightning_recovery(&self, mut saved: LightningRecovery) -> anyhow::Result<()> {
		let action_id = saved.direction.action_id(saved.payment_hash);
		if saved.status == LightningRecoveryStatus::Starting {
			let inputs = self.inner.db.get_wallet_vtxos(&saved.vtxo_ids).await?;
			ensure!(inputs.len() == saved.vtxo_ids.len(),
				"Lightning recovery inputs could not be loaded in full");
			let started: HashSet<_> = self.inner.db.get_exit_vtxo_entries_by_ids(&saved.vtxo_ids)
				.await?.into_iter().filter(|entry| entry.state.kind() != ExitStateKind::Canceled)
				.map(|entry| entry.vtxo_id).collect();
			let mut to_start = Vec::new();
			for input in inputs {
				if started.contains(&input.id()) {
					continue;
				}
				match &input.state {
					VtxoState::Locked { holder: Some(VtxoLockHolder::Action { id }) }
						if *id == action_id => {},
					VtxoState::Locked { holder: Some(VtxoLockHolder::Movement { id }) }
						if *id == saved.movement_id => {},
					_ => bail!("Lightning recovery input owner changed"),
				}
				to_start.push(input);
			}

			self.exit_mgr().start_exit_for_reviewed_vtxos(&to_start).await?;
			ensure!(self.exit_mgr().has_all_recorded_exits(&saved.vtxo_ids).await?,
				"incomplete Lightning recovery exit checkpoints");

			saved.status = LightningRecoveryStatus::ExitStarted;
			let mut update = MovementUpdate::new()
				.replace_exited_vtxos(saved.vtxo_ids.iter().copied())
				.metadata([(RECOVERY_METADATA.into(), serde_json::to_value(&saved)?)]);
			if saved.direction == LightningRecoveryDirection::Send {
				update = update.effective_balance(SignedAmount::ZERO).fee(Amount::ZERO);
			}
			self.inner.movements.finish_movement_with_update(
				saved.movement_id, MovementStatus::Failed, update,
			).await?;
		}
		self.inner.db.remove_wallet_action_checkpoint(&action_id).await
	}
}

fn send_exit_safety_height(
	tree_expiry: BlockHeight, exit_delta: BlockDelta, margin: BlockDelta,
) -> anyhow::Result<BlockHeight> {
	// HTLC expiry opens the user's send refund clause. The backing tree is
	// the deadline. Leave time for the refund clause's double CSV delay.
	let lead = exit_delta.checked_add(exit_delta).and_then(|d| d.checked_add(margin))
		.context("Lightning send exit delta overflows")?;
	Ok(tree_expiry.saturating_sub(lead))
}
