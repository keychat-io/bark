//! Recovery of the exact split outputs before the offboard reaches forfeit signing.

use std::collections::HashSet;

use anyhow::Context;
use bitcoin::{Amount, SignedAmount};
use bitcoin_ext::BlockHeight;
use log::warn;

use ark::VtxoId;

use super::{Offboard, OffboardKind, Progress};
use crate::actions::WalletActionId;
use crate::exit::{ExitFeeEstimate, ExitStateKind};
use crate::movement::{Movement, MovementId, MovementStatus};
use crate::movement::update::MovementUpdate;
use crate::vtxo::{VtxoLockHolder, VtxoState};
use crate::{Wallet, WalletVtxo};

/// Durable association on the original send movement, written after every
/// recovered VTXO has a unilateral exit checkpoint.
pub const OFFBOARD_RECOVERY_METADATA_KEY: &str = "keychat_offboard_recovery";

#[derive(Debug, thiserror::Error)]
#[error("failed to register arkoor split VTXO transactions: {0:#}")]
pub(crate) struct SplitRegistrationFailed(#[source] pub anyhow::Error);

/// Durable observations of the registration step. An ordinary retry can
/// report the first failure; only a subsequent fixed maintenance pass can
/// reconfirm it for automatic recovery.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistrationRecovery {
	#[default]
	Unobserved,
	Failed,
	Reconfirmed,
	Starting(OffboardRecoveryQuote),
}

/// The exact split outputs and the estimated fees to recover them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OffboardRecoveryQuote {
	pub vtxo_ids: Vec<VtxoId>,
	/// Gross sum of the offboard outputs and all change outputs.
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub recoverable_amount: Amount,
	pub fees: ExitFeeEstimate,
}

impl OffboardRecoveryQuote {
	/// Estimated wallet receipt after claiming. Broadcast fees are paid
	/// separately from confirmed Bitcoin funding.
	pub fn returned_amount(&self) -> Amount {
		self.recoverable_amount.checked_sub(self.fees.claim_fee).unwrap_or(Amount::ZERO)
	}

	pub fn is_economic(&self) -> bool {
		self.fees.total() < self.recoverable_amount
	}
}

#[derive(Debug, thiserror::Error)]
#[error("offboard recovery quote changed")]
pub struct OffboardRecoveryQuoteChanged;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OffboardRecoveryState {
	Available,
	/// A choice was committed; continue missing exit registrations with the
	/// exact accepted quote even if market fees have changed on retry.
	Starting(OffboardRecoveryQuote),
	/// All exact VTXOs have been handed to the unilateral exit owner.
	ExitStarted(OffboardRecoveryQuote),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffboardRecovery {
	pub automatic: bool,
	pub operation_id: WalletActionId,
	pub movement_id: MovementId,
	pub vtxo_ids: Vec<VtxoId>,
	pub recoverable_amount: Amount,
	pub earliest_expiry_height: BlockHeight,
	pub safety_height: BlockHeight,
	pub state: OffboardRecoveryState,
	registration_reconfirmed: bool,
}

impl OffboardRecovery {
	pub fn automatic_at(&self, tip: BlockHeight) -> bool {
		matches!(self.state, OffboardRecoveryState::Available)
			&& (self.registration_reconfirmed || tip >= self.safety_height)
	}
}

#[derive(Serialize, Deserialize)]
struct RecoveryReceipt {
	#[serde(default = "legacy_automatic_recovery")]
	automatic: bool,
	quote: OffboardRecoveryQuote,
	earliest_expiry_height: BlockHeight,
	safety_height: BlockHeight,
}

pub(super) fn legacy_automatic_recovery() -> bool { true }

fn operation_id(movement: &Movement) -> Option<&str> {
	if movement.subsystem.kind != "send_onchain" {
		return None;
	}
	movement.metadata.get("send_onchain_operation_id").and_then(serde_json::Value::as_str)
}

fn recoverable_phase(action: &Offboard) -> bool {
	matches!(action.kind, OffboardKind::SendOnchain { .. })
		&& matches!(action.progress, Progress::ArkoorRegistrationRequired {
			recovery: RegistrationRecovery::Failed | RegistrationRecovery::Reconfirmed
				| RegistrationRecovery::Starting(_),
			..
		})
}

impl Wallet {
	/// Called under the action lock, after a movement write succeeded but
	/// deleting its already-handed-off action was interrupted.
	pub(crate) async fn retire_completed_offboard_handoff(&self, action: &Offboard)
		-> anyhow::Result<bool>
	{
		let Progress::ArkoorRegistrationRequired { recovery: RegistrationRecovery::Starting(accepted), .. } =
			&action.progress else { return Ok(false) };
		let movement = self.send_onchain_movement(&action.id).await?
			.context("offboard movement missing")?;
		let Some(proof) = movement.metadata.get(OFFBOARD_RECOVERY_METADATA_KEY) else { return Ok(false) };
		let receipt: RecoveryReceipt = serde_json::from_value(proof.clone())?;
		ensure_matching_quote(accepted, &receipt.quote)?;
		self.inner.db.remove_wallet_action_checkpoint(&action.id).await?;
		Ok(true)
	}

	/// Live exact-offboard candidates, including interrupted exit handoffs.
	pub async fn offboard_recoveries(&self) -> anyhow::Result<Vec<OffboardRecovery>> {
		let mut result = Vec::new();
		for action in self.pending_offboards().await?.iter().filter(|action| recoverable_phase(action)) {
			let candidate = async {
				let Some(movement) = self.send_onchain_movement(&action.id).await? else { return Ok(None) };
				self.recovery_from_movement(&movement, Some(action)).await
			}.await;
			match candidate {
				Ok(Some(recovery)) => result.push(recovery),
				Ok(None) => {},
				Err(error) => warn!("Unable to read offboard {} recovery: {error:#}", action.id),
			}
		}
		Ok(result)
	}

	/// Inputs whose scoped exit handoff is committed. A bad accepted scope
	/// must leave funding protection in place until its record can be read.
	pub async fn committed_offboard_recovery_ids(&self) -> anyhow::Result<Vec<VtxoId>> {
		let mut ids = Vec::new();
		for action in self.pending_offboards().await? {
			let Progress::ArkoorRegistrationRequired {
				offboard_vtxo_ids, change_vtxo_ids, recovery: RegistrationRecovery::Starting(quote),
			} = &action.progress else { continue };
			let mut expected = offboard_vtxo_ids.iter().chain(change_vtxo_ids)
				.copied().collect::<Vec<_>>();
			expected.sort_unstable();
			ensure!(matches!(action.kind, OffboardKind::SendOnchain { .. })
				&& !offboard_vtxo_ids.is_empty() && expected == quote.vtxo_ids,
				"invalid accepted offboard recovery scope");
			ids.extend(expected);
		}
		ids.sort_unstable();
		ensure!(ids.windows(2).all(|pair| pair[0] != pair[1]), "overlapping offboard recovery scopes");
		Ok(ids)
	}

	/// Returns exact recovery status even after the action has been retired.
	pub async fn offboard_recovery_status(&self, id: &WalletActionId)
		-> anyhow::Result<Option<OffboardRecovery>>
	{
		let action = self.offboard_checkpoint(id).await?;
		let Some(movement) = self.send_onchain_movement(id).await? else { return Ok(None) };
		self.recovery_from_movement(&movement, action.as_ref()).await
	}

	/// Reads recovery directly by the original payment movement's identity.
	pub async fn offboard_recovery_for_movement(&self, id: MovementId)
		-> anyhow::Result<Option<OffboardRecovery>>
	{
		let movement = self.inner.db.get_movement_by_id(id).await?;
		let Some(operation) = operation_id(&movement) else { return Ok(None) };
		let action = self.offboard_checkpoint(&operation.to_owned()).await?;
		self.recovery_from_movement(&movement, action.as_ref()).await
	}

	async fn recovery_from_movement(&self, movement: &Movement, action: Option<&Offboard>)
		-> anyhow::Result<Option<OffboardRecovery>>
	{
		let Some(operation_id) = operation_id(movement) else { return Ok(None) };
		if let Some(receipt) = movement.metadata.get(OFFBOARD_RECOVERY_METADATA_KEY) {
			let RecoveryReceipt { quote, earliest_expiry_height, safety_height, automatic } =
				serde_json::from_value(receipt.clone()).context("invalid offboard recovery receipt")?;
			return Ok(Some(OffboardRecovery {
				automatic,
				operation_id: operation_id.into(),
				movement_id: movement.id,
				vtxo_ids: quote.vtxo_ids.clone(),
				recoverable_amount: quote.recoverable_amount,
				earliest_expiry_height,
				safety_height,
				state: OffboardRecoveryState::ExitStarted(quote),
				registration_reconfirmed: false,
			}));
		}
		let Some(action) = action.filter(|action| recoverable_phase(action)) else { return Ok(None) };
		let Progress::ArkoorRegistrationRequired { offboard_vtxo_ids, change_vtxo_ids, recovery } =
			&action.progress else { unreachable!("checked recoverable_phase") };
		let OffboardKind::SendOnchain { input_vtxo_ids, .. } = &action.kind
			else { unreachable!("checked recoverable_phase") };
		ensure!(operation_id == action.id && movement.status == MovementStatus::Pending,
			"offboard recovery movement owner changed");
		ensure!(!movement.metadata.contains_key("offboard_txid")
			&& !movement.metadata.contains_key("offboard_tx"),
			"offboard already has signed transaction evidence");
		let vtxo_ids = split_exit_ids(movement, input_vtxo_ids, offboard_vtxo_ids, change_vtxo_ids)?;
		let vtxos = self.inner.db.get_wallet_vtxos(&vtxo_ids).await?;
		let recoverable_amount = checked_principal(action, &vtxos, offboard_vtxo_ids)?;
		let margin = self.config().vtxo_exit_margin;
		let earliest_expiry_height = vtxos.iter().map(|v| v.expiry_height()).min()
			.context("missing offboard recovery VTXOs")?;
		let safety_height = vtxos.iter().map(|v| {
			v.expiry_height().saturating_sub(v.exit_delta()).saturating_sub(margin)
		}).min().context("missing offboard recovery VTXOs")?;
		let state = match recovery {
			RegistrationRecovery::Starting(quote) => OffboardRecoveryState::Starting(quote.clone()),
			_ => OffboardRecoveryState::Available,
		};
		Ok(Some(OffboardRecovery {
			automatic: action.recovery_automatic,
			operation_id: operation_id.into(),
			movement_id: movement.id,
			vtxo_ids,
			recoverable_amount,
			earliest_expiry_height,
			safety_height,
			state,
			registration_reconfirmed: *recovery == RegistrationRecovery::Reconfirmed,
		}))
	}

	/// Prices all exact outputs against the current chain and confirmed fee
	/// coins. A quote alone never starts a recovery.
	pub async fn quote_offboard_recovery(&self, id: &WalletActionId)
		-> anyhow::Result<OffboardRecoveryQuote>
	{
		let recovery = self.offboard_recovery_status(id).await?
			.context("offboard has no exact split recovery")?;
		match recovery.state {
			OffboardRecoveryState::Available => self.quote_offboard_split(&recovery).await,
			OffboardRecoveryState::Starting(quote) | OffboardRecoveryState::ExitStarted(quote) => Ok(quote),
		}
	}

	async fn quote_offboard_split(&self, recovery: &OffboardRecovery)
		-> anyhow::Result<OffboardRecoveryQuote>
	{
		let missing = self.preflight_offboard_exits(recovery).await?;
		ensure!(missing.len() == recovery.vtxo_ids.len(), "offboard recovery already has exits");
		let fees = self.estimate_emergency_exit_fee_with_funding(&recovery.vtxo_ids, None, None).await?;
		Ok(OffboardRecoveryQuote {
			vtxo_ids: recovery.vtxo_ids.clone(),
			recoverable_amount: recovery.recoverable_amount,
			fees,
		})
	}

	/// Starts only the exact offboard recovery reviewed by the caller.
	pub async fn start_offboard_recovery(&self, id: &WalletActionId, expected: &OffboardRecoveryQuote)
		-> anyhow::Result<OffboardRecoveryQuote>
	{
		self.start_offboard_recovery_inner(id, expected, false).await
	}

	/// Starts an economically viable recovery after the failure was
	/// reconfirmed or the safety height was reached. An already accepted
	/// intent resumes independently of trigger or fee changes.
	pub async fn start_automatic_offboard_recovery(
		&self, id: &WalletActionId, expected: &OffboardRecoveryQuote,
	) -> anyhow::Result<OffboardRecoveryQuote> {
		self.start_offboard_recovery_inner(id, expected, true).await
	}

	async fn start_offboard_recovery_inner(
		&self, id: &WalletActionId, expected: &OffboardRecoveryQuote, automatic: bool,
	) -> anyhow::Result<OffboardRecoveryQuote> {
		let _guard = self.inner.lock_manager.try_lock(id).await.context("offboard already in progress")?;
		let action = self.offboard_checkpoint(id).await?;
		let movement = self.send_onchain_movement(id).await?.context("offboard movement missing")?;
		let recovery = self.recovery_from_movement(&movement, action.as_ref()).await?
			.context("offboard has no exact split recovery")?;

		match &recovery.state {
			OffboardRecoveryState::ExitStarted(quote) => {
				ensure_matching_quote(expected, quote)?;
				if let Some(action) = action {
					ensure!(matches!(action.progress, Progress::ArkoorRegistrationRequired {
						recovery: RegistrationRecovery::Starting(ref accepted), ..
					} if accepted == quote), "offboard exit receipt conflicts with the remaining checkpoint");
					self.inner.db.remove_wallet_action_checkpoint(id).await?;
				}
				return Ok(quote.clone());
			},
			OffboardRecoveryState::Starting(quote) => ensure_matching_quote(expected, quote)?,
			OffboardRecoveryState::Available => {
				if automatic {
					let tip = self.chain().tip().await?;
					ensure!(recovery.automatic_at(tip), "offboard registration failure has not been reconfirmed");
				}
				let quote = self.quote_offboard_split(&recovery).await?;
				ensure_matching_quote(expected, &quote)?;
				ensure!(!automatic || quote.is_economic(), "offboard recovery would cost its recoverable value");
				let mut action = action.context("offboard recovery checkpoint missing")?;
				let Progress::ArkoorRegistrationRequired { recovery, .. } = &mut action.progress
					else { unreachable!("checked recovery state") };
				*recovery = RegistrationRecovery::Starting(quote);
				action.recovery_automatic = automatic;
				self.inner.db.upsert_wallet_action_checkpoint(id, &action.into()).await?;
			},
		}
		let mut accepted = recovery;
		if accepted.state == OffboardRecoveryState::Available { accepted.automatic = automatic; }
		self.complete_offboard_handoff(&accepted, expected).await?;
		Ok(expected.clone())
	}

	async fn complete_offboard_handoff(
		&self, recovery: &OffboardRecovery, quote: &OffboardRecoveryQuote,
	) -> anyhow::Result<()> {
		ensure!(quote.vtxo_ids == recovery.vtxo_ids && quote.recoverable_amount == recovery.recoverable_amount,
			"accepted offboard recovery scope changed");
		let missing = self.preflight_offboard_exits(recovery).await?;
		self.exit_mgr().start_exit_for_reviewed_vtxos(&missing).await?;
		ensure!(self.exit_mgr().has_all_recorded_exits(&quote.vtxo_ids).await?,
			"incomplete offboard recovery exit checkpoints");
		let receipt = RecoveryReceipt {
			automatic: recovery.automatic,
			quote: quote.clone(),
			earliest_expiry_height: recovery.earliest_expiry_height,
			safety_height: recovery.safety_height,
		};
		self.inner.movements.finish_movement_with_update(
			recovery.movement_id,
			MovementStatus::Failed,
			MovementUpdate::new()
				.effective_balance(SignedAmount::ZERO)
				.exited_vtxos(quote.vtxo_ids.iter().copied())
				.metadata([(OFFBOARD_RECOVERY_METADATA_KEY.into(), serde_json::to_value(receipt)?)]),
		).await?;

		// Exact VTXOs stay locked for their exit owner. Generic action cleanup
		// would make unregistered funds spendable before the exit broadcasts.
		self.inner.db.remove_wallet_action_checkpoint(&recovery.operation_id).await
	}

	async fn preflight_offboard_exits(&self, recovery: &OffboardRecovery)
		-> anyhow::Result<Vec<WalletVtxo>>
	{
		let entries = self.inner.db.get_exit_vtxo_entries().await?;
		let recorded = entries.into_iter().filter(|entry| entry.state.kind() != ExitStateKind::Canceled)
			.map(|entry| entry.vtxo_id).collect::<HashSet<_>>();
		let ids = recovery.vtxo_ids.iter().filter(|id| !recorded.contains(id)).copied().collect::<Vec<_>>();
		let expected_owner = VtxoState::Locked {
			holder: Some(VtxoLockHolder::Action { id: recovery.operation_id.clone() }),
		};
		let vtxos = self.inner.db.get_wallet_vtxos(&ids).await?;
		ensure!(vtxos.iter().all(|v| v.state == expected_owner), "offboard recovery VTXO owner changed");
		for vtxo in self.inner.db.get_full_vtxos(&ids).await? {
			vtxo.check_standard().with_context(|| format!("non-standard offboard recovery VTXO {}", vtxo.id()))?;
		}
		Ok(vtxos)
	}
}

fn ensure_matching_quote(expected: &OffboardRecoveryQuote, current: &OffboardRecoveryQuote)
	-> anyhow::Result<()>
{
	if expected == current { Ok(()) } else { Err(OffboardRecoveryQuoteChanged.into()) }
}

fn split_exit_ids(
	movement: &Movement, originals: &[VtxoId], offboard: &[VtxoId], change: &[VtxoId],
) -> anyhow::Result<Vec<VtxoId>> {
	ensure!(!offboard.is_empty(), "missing exact offboard VTXO");
	let recorded_offboard: Vec<VtxoId> = serde_json::from_value(
		movement.metadata.get("offboard_vtxos").context("missing exact offboard VTXOs")?.clone(),
	).context("invalid exact offboard VTXOs")?;
	ensure!(recorded_offboard == offboard
		&& same_ids(&movement.output_vtxos, change)
		&& same_ids(&movement.input_vtxos, originals), "offboard recovery movement scope changed");
	let mut ids = offboard.iter().chain(change).copied().collect::<Vec<_>>();
	ids.sort_unstable();
	ensure!(ids.windows(2).all(|pair| pair[0] != pair[1])
		&& originals.iter().all(|id| ids.binary_search(id).is_err()),
		"offboard recovery VTXOs overlap");
	Ok(ids)
}

fn same_ids(left: &[VtxoId], right: &[VtxoId]) -> bool {
	left.len() == right.len() && left.iter().collect::<HashSet<_>>() == right.iter().collect::<HashSet<_>>()
}

fn checked_principal(action: &Offboard, vtxos: &[WalletVtxo], offboard: &[VtxoId])
	-> anyhow::Result<Amount>
{
	let offboard_amount = vtxos.iter().filter(|v| offboard.contains(&v.id()))
		.try_fold(Amount::ZERO, |sum, v| sum.checked_add(v.amount()));
	ensure!(offboard_amount.is_some()
		&& offboard_amount == action.onchain_output_amount.checked_add(action.committed_fee),
		"exact offboard amount changed");
	vtxos.iter().try_fold(Amount::ZERO, |sum, v| sum.checked_add(v.amount()))
		.filter(|amount| *amount <= Amount::MAX_MONEY).context("offboard recovery amount overflow")
}
