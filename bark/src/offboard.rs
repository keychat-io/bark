
use anyhow::Context;
use bitcoin::{Amount, Txid};
use log::{info, warn};

use ark::vtxo::VtxoRef;

use crate::Wallet;
use crate::actions::{DriveMode, WalletActionId};
use crate::actions::offboard::{
	Offboard, Progress, RegistrationRecovery, SplitRegistrationFailed, StartOffboardSpec, start_offboard,
};
use crate::movement::MovementId;

/// What an offboard call broadcast, and where it shows up in history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffboardResult {
	/// The offboard transaction the server built and we broadcast.
	pub txid: Txid,
	/// The movement that records this offboard. A caller can attach its own
	/// data to the right history entry with it.
	pub movement_id: MovementId,
}

impl Wallet {
	/// Returns every in-progress offboard checkpoint.
	pub async fn pending_offboards(&self) -> anyhow::Result<Vec<Offboard>> {
		let mut result = Vec::new();
		for cp in self.inner.db.get_all_wallet_action_checkpoints().await? {
			if let Some(o) = cp.into_offboard() {
				result.push(o);
			}
		}
		Ok(result)
	}

	/// Drives every pending offboard until it parks, a step fails, or it finishes.
	///
	/// An error on one offboard is logged and does not stop the others.
	/// It skips any offboard that another caller is already driving.
	pub async fn sync_pending_offboards(&self) -> anyhow::Result<()> {
		self.sync_pending_offboards_inner(false).await
	}

	/// One fixed maintenance pass. An actual repeat registration failure may
	/// now qualify the exact split for automatic unilateral recovery.
	pub async fn maintain_pending_offboards(&self) -> anyhow::Result<()> {
		self.sync_pending_offboards_inner(true).await
	}

	async fn sync_pending_offboards_inner(&self, reconfirm_failure: bool) -> anyhow::Result<()> {
		let pending = self.pending_offboards().await?;
		if pending.is_empty() {
			return Ok(());
		}
		info!("Syncing {} pending offboard(s)", pending.len());
		for action in pending {
			let id = action.id();
			if let Err(e) = self.drive_pending_offboard(&id, reconfirm_failure).await {
				warn!("Failed to sync offboard {}: {:#}", id, e);
			}
		}
		Ok(())
	}

	/// Fetches the current checkpoint for the given action id, if any.
	pub async fn offboard_checkpoint(&self, id: &WalletActionId)
		-> anyhow::Result<Option<Offboard>>
	{
		Ok(self.inner.db.get_wallet_action_checkpoint(id).await?
			.and_then(|cp| cp.into_offboard()))
	}

	/// Send to an onchain address using your offchain balance.
	///
	/// We can only offboard whole VTXOs, so this kicks off an arkoor
	/// split first to produce an exact-sized vtxo plus change, then
	/// offboards the new vtxo.
	pub async fn send_onchain(
		&self,
		destination: bitcoin::Address,
		amount: Amount,
	) -> anyhow::Result<OffboardResult> {
		let action = start_offboard(
			self, destination, StartOffboardSpec::SendOnchain { amount }, None,
		).await?;
		self.run_offboard(action).await
	}

	/// Persist the confirmed intent before any split/sign/broadcast. The
	/// caller owns the operation id; reentry never creates another action.
	/// Existing actions retain their original terms and are driven by sync.
	pub async fn start_send_onchain_confirmed(
		&self, id: WalletActionId, destination: bitcoin::Address,
		amount: Amount, expected: &crate::FeeEstimate,
	) -> anyhow::Result<()> {
		if !id.starts_with("keychat-btc-") || id.len() != 48 {
			bail!("invalid send-onchain operation id");
		}
		let _guard = self.inner.lock_manager.try_lock(&id).await
			.context("send-onchain operation already in progress")?;
		if let Some(action) = self.offboard_checkpoint(&id).await? {
			if action.check_destination(self.network().await?)? != destination
				|| action.onchain_output_amount != amount || action.committed_fee != expected.fee
			{
				bail!("send-onchain operation terms changed");
			}
			return Ok(());
		}
		if let Some(movement) = self.send_onchain_movement(&id).await? {
			if movement.sent_to != vec![crate::movement::MovementDestination::bitcoin(destination, amount)]
				|| movement.offchain_fee != expected.fee
			{
				bail!("send-onchain operation terms changed");
			}
			return Ok(());
		}
		let mut action = start_offboard(
			self, destination, StartOffboardSpec::SendOnchain { amount }, Some(expected),
		).await?;
		action.id = id.clone();
		self.inner.db.upsert_wallet_action_checkpoint(&id, &action.into()).await
			.context("failed to persist send-onchain checkpoint")
	}

	/// Terminal movements outlive checkpoints, preserving idempotency even
	/// after settlement or a server rejection and process restart.
	pub async fn send_onchain_movement(&self, id: &str)
		-> anyhow::Result<Option<crate::movement::Movement>>
	{
		let matches_id = |movement: &crate::movement::Movement| {
			movement.subsystem.kind == "send_onchain"
				&& movement.metadata.get("send_onchain_operation_id")
					.and_then(serde_json::Value::as_str) == Some(id)
		};
		if let Some(movement_id) = self.inner.db.get_movement_id_by_action(id).await? {
			let movement = self.inner.db.get_movement_by_id(movement_id).await?;
			if matches_id(&movement) {
				return Ok(Some(movement));
			}
		}
		Ok(self.inner.db.get_all_movements().await?.into_iter().find(matches_id))
	}

	/// Advances an existing operation only. A missing checkpoint never
	/// authorizes starting another payment.
	pub async fn progress_offboard(&self, id: &WalletActionId) -> anyhow::Result<()> {
		self.drive_pending_offboard(id, false).await
	}

	async fn drive_pending_offboard(&self, id: &WalletActionId, reconfirm_failure: bool)
		-> anyhow::Result<()>
	{
		let Some(mut checkpoint) = self.try_lock_action::<Offboard>(id).await? else { return Ok(()) };
		// A snapshot read before acquiring the action lock may still show
		// registration after the action has advanced or chosen an exit.
		let Some(action) = checkpoint.get() else { return Ok(()) };
		if self.retire_completed_offboard_handoff(action).await? {
			return Ok(());
		}
		let known_failure = matches!(action.progress, Progress::ArkoorRegistrationRequired {
			recovery: RegistrationRecovery::Failed, ..
		});
		let outcome = self.drive_checkpoint_retaining(
			&mut checkpoint, DriveMode::UntilParkOrDone,
		).await;
		if reconfirm_failure && known_failure
			&& outcome.as_ref().is_err_and(|error| error.is::<SplitRegistrationFailed>())
		{
			checkpoint.update(self, |action| {
				if let Progress::ArkoorRegistrationRequired { recovery, .. } = &mut action.progress {
					*recovery = RegistrationRecovery::Reconfirmed;
				}
			}).await?;
		}
		outcome
	}

	/// Offboard all VTXOs to a given [bitcoin::Address].
	pub async fn offboard_all(&self, address: bitcoin::Address) -> anyhow::Result<OffboardResult> {
		let input_vtxos = self.spendable_vtxos().await?;
		let action = start_offboard(
			self, address, StartOffboardSpec::OffboardWhole { vtxos: input_vtxos }, None,
		).await?;
		self.run_offboard(action).await
	}

	/// Offboard all VTXOs only if the fee quote still matches the one the
	/// embedding application asked the user to confirm.
	pub async fn offboard_all_confirmed(
		&self,
		address: bitcoin::Address,
		expected_quote: &crate::FeeEstimate,
	) -> anyhow::Result<Txid> {
		let input_vtxos = self.spendable_vtxos().await?;
		let action = start_offboard(
			self,
			address,
			StartOffboardSpec::OffboardWhole { vtxos: input_vtxos },
			Some(expected_quote),
		).await?;
		self.run_offboard(action).await.map(|result| result.txid)
	}

	/// Offboard the given VTXOs to a given [bitcoin::Address].
	pub async fn offboard_vtxos<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
		address: bitcoin::Address,
	) -> anyhow::Result<OffboardResult> {
		let mut input_vtxos = vec![];
		for v in vtxos {
			let id = v.vtxo_id();
			let vtxo = match self.inner.db.get_wallet_vtxo(id).await? {
				Some(vtxo) => vtxo,
				_ => bail!("cannot find requested vtxo: {}", id),
			};
			input_vtxos.push(vtxo);
		}
		let action = start_offboard(
			self, address, StartOffboardSpec::OffboardWhole { vtxos: input_vtxos }, None,
		).await?;
		self.run_offboard(action).await
	}

	/// Offboard selected VTXOs only if the fee quote still matches the one
	/// the embedding application asked the user to confirm.
	pub async fn offboard_vtxos_confirmed<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
		address: bitcoin::Address,
		expected_quote: &crate::FeeEstimate,
	) -> anyhow::Result<Txid> {
		let mut input_vtxos = Vec::new();
		for v in vtxos {
			let id = v.vtxo_id();
			let vtxo = self.inner.db.get_wallet_vtxo(id).await?
				.with_context(|| format!("cannot find requested vtxo: {id}"))?;
			input_vtxos.push(vtxo);
		}
		let action = start_offboard(
			self,
			address,
			StartOffboardSpec::OffboardWhole { vtxos: input_vtxos },
			Some(expected_quote),
		).await?;
		self.run_offboard(action).await.map(|result| result.txid)
	}

	async fn run_offboard(&self, action: Offboard) -> anyhow::Result<OffboardResult> {
		let offboard_id = action.id();
		let mut checkpoint = self.try_lock_action::<Offboard>(&offboard_id).await?
			.context("offboard action already in progress")?;

		checkpoint.create(self, action).await
			.context("failed to persist initial offboard checkpoint")?;

		// Drive once synchronously to get past the server interaction; the
		// rest (confirmation polling) is left to sync_pending_offboards.
		self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone).await?;

		match self.offboard_checkpoint(&offboard_id).await? {
			Some(o) => match o.progress {
				Progress::AwaitingConfirmations { offboard_txid, movement_id, .. } => {
					Ok(OffboardResult { txid: offboard_txid, movement_id })
				},
				// A transient error parked the action before broadcast (the
				// executor logged the error itself). The checkpoint
				// survives, so the next wallet sync re-drives it.
				other => bail!(
					"offboard {} could not complete yet (parked in {:?}); \
					it remains pending and will be retried on wallet sync",
					offboard_id, other,
				),
			},
			None => bail!("offboard {} finished without producing a txid", offboard_id),
		}
	}
}
