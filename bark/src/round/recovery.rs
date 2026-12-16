//! Recover an accepted delegated submission without submitting it again.
//!
//! Hints are kept on the original movement before the shared mailbox cursor
//! advances. They are evidence to query, never authority to spend or settle.
use super::*;
use crate::movement::Movement;
use crate::vtxo::{VtxoLockHolder, VtxoState};
use std::collections::HashSet;

#[cfg(all(test, feature = "sqlite", feature = "native"))]
mod tests;

pub(super) const REFRESH_RECOVERY_LOCK: &str = "round.refresh-recovery";

pub struct ForceExitPreview {
	pub vtxos: Vec<WalletVtxo>,
	pub eligible_ids: Vec<ark::VtxoId>,
	pub transaction_count: u32,
}

fn orphan(m: &Movement, live: &HashSet<MovementId>) -> bool {
	m.subsystem.name == Subsystem::ROUND.as_name()
		&& m.subsystem.kind == RoundMovement::Refresh.to_string()
		&& m.status == MovementStatus::Pending
		&& !live.contains(&m.id)
		&& !m.metadata.contains_key("delegated_round_state")
		&& m.metadata
			.get("refresh_submission_rejected")
			.and_then(|v| v.as_bool())
			!= Some(true)
		&& m.metadata
			.get("keychat_refresh_rpc_started")
			.and_then(|v| v.as_bool())
			!= Some(false)
}

fn exact_inputs(m: &Movement, part: &RoundParticipation, remote: &[ark::VtxoId]) -> bool {
	let expected = m.input_vtxos.iter().copied().collect::<HashSet<_>>();
	!expected.is_empty()
		&& expected.len() == m.input_vtxos.len()
		&& expected.len() == part.inputs.len()
		&& expected == part.inputs.iter().map(|v| v.id()).collect()
		&& expected.len() == remote.len()
		&& expected == remote.iter().copied().collect()
}

fn exit_participation(m: &Movement) -> anyhow::Result<RoundParticipation> {
	serde_json::from_value(m.metadata.get("keychat_refresh_exit_participation")
		.or_else(|| m.metadata.get("delegated_participation"))
		.context("missing refresh exit terms")?.clone()).map_err(Into::into)
}

fn has_pre_forfeit_proof(m: &Movement) -> bool {
	m.metadata
		.get("keychat_refresh_safety_version")
		.and_then(|v| v.as_u64())
		== Some(1)
		&& m.metadata
			.get("keychat_refresh_forfeit_started")
			.and_then(|v| v.as_bool())
			== Some(false)
		&& !m.metadata.contains_key("delegated_round_state")
}

impl Wallet {
	/// Exceptional expiry facts only. This local observation grants no spending,
	/// cancellation or exit authority and never fetches a chain tip.
	pub async fn stalled_refresh_expiry(
		&self,
		now: u64,
		grace_seconds: u64,
	) -> anyhow::Result<Option<(BlockHeight, BlockHeight)>> {
		let Some(tip) = self.inner.chain.last_observed_tip().await else {
			return Ok(None);
		};
		let snapshot = self.inner.db.round_spend_snapshot().await?;
		snapshot.reservations()?;
		let live = snapshot
			.rounds
			.iter()
			.filter_map(|r| r.movement_id())
			.collect::<HashSet<_>>();
		let threshold =
			tip + bitcoin_ext::BlockDelta::from(self.inner.config.vtxo_refresh_expiry_threshold);
		let server = self.properties().await?.server_pubkey;
		let mut nearest = None;
		for m in &snapshot.movements {
			if m.metadata
				.get("keychat_refresh_exit_intent")
				.and_then(|v| v.as_bool())
				== Some(true)
			{
				continue;
			}
			let orphan_stalled = orphan(m, &live)
				&& u64::try_from(m.time.created_at.as_second())
					.ok()
					.is_some_and(|created| now >= created && now - created >= grace_seconds);
			if orphan_stalled {
				let target: Option<BlockHeight> = m
					.metadata
					.get("scheduled_height")
					.map(|value| serde_json::from_value(value.clone()))
					.transpose()?
					.flatten();
				if target.is_some_and(|height| tip < height) {
					continue;
				}
			}
			let scheduled_stalled = m.status == MovementStatus::Pending
				&& m.subsystem.name == Subsystem::ROUND.as_name()
				&& m.subsystem.kind == RoundMovement::Refresh.to_string()
				&& snapshot.rounds.iter().any(|r| {
					r.movement_id() == Some(m.id)
						&& r.is_scheduled_waiting()
						&& r.scheduled_height().is_some_and(|h| tip >= h)
				}) && m
				.metadata
				.get("keychat_scheduled_due_pending_since")
				.and_then(|v| v.as_u64())
				.zip(
					m.metadata
						.get("keychat_scheduled_due_pending_checked")
						.and_then(|v| v.as_u64()),
				)
				.is_some_and(|(since, checked)| {
					checked >= since && now >= checked && checked - since >= grace_seconds
				});
			if !orphan_stalled && !scheduled_stalled {
				continue;
			}
			for id in &m.input_vtxos {
				let input = snapshot
					.vtxos
					.iter()
					.find(|v| v.id() == *id)
					.context("missing stalled refresh input")?;
				ensure!(
					server == Some(input.server_pubkey()),
					"stalled refresh server mismatch"
				);
				self.get_vtxo_key(input)
					.await
					.context("stalled refresh input not owned")?;
				ensure!(
					input.state == VtxoState::Spendable
						|| input.state
							== VtxoState::Locked {
								holder: Some(VtxoLockHolder::from(m.id))
							},
					"stalled refresh input unavailable"
				);
				if input.expiry_height() <= threshold {
					nearest = Some(
						nearest.map_or(input.expiry_height(), |height: BlockHeight| {
							height.min(input.expiry_height())
						}),
					);
				}
			}
		}
		Ok(nearest.map(|expiry| (tip, expiry)))
	}

	/// Read-only expiry facts for unresolved original submissions. This does not
	/// query spend status, quote a new refresh, or release a reservation.
	pub async fn refresh_recovery_expiry_vtxos(&self) -> anyhow::Result<Option<Vec<WalletVtxo>>> {
		let orphans = self.orphan_refresh_movements().await?;
		if orphans.is_empty() {
			return Ok(None);
		}
		let tip = self.inner.chain.tip().await?;
		let threshold = tip + bitcoin_ext::BlockDelta::from(self.inner.config.vtxo_refresh_expiry_threshold);
		let server = self.properties().await?.server_pubkey;
		let mut result = Vec::new();
		let mut seen = HashSet::new();
		for m in orphans {
			for id in m.input_vtxos {
				ensure!(seen.insert(id), "overlapping refresh expiry reservations");
				let mut input = self.get_vtxo_by_id(id).await?;
				ensure!(
					server == Some(input.server_pubkey()),
					"refresh expiry server mismatch"
				);
				self.get_vtxo_key(&input)
					.await
					.context("refresh expiry input not owned")?;
				ensure!(
					input.state == VtxoState::Spendable
						|| input.state
							== VtxoState::Locked {
								holder: Some(VtxoLockHolder::from(m.id))
							},
					"refresh expiry input no longer reserved"
				);
				if input.expiry_height() <= threshold {
					// Project legacy Spendable rows as reserved too; display is not
					// spending authority and does not change their durable state.
					input.state = VtxoState::Locked {
						holder: Some(VtxoLockHolder::from(m.id)),
					};
					result.push(input);
				}
			}
		}
		Ok(Some(result))
	}

	/// Exit preview and execution share this exact local scope. Missing legacy
	/// proof is deliberately not equivalent to a pre-forfeit checkpoint.
	pub async fn force_exit_vtxos(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		Ok(self.force_exit_preview().await?.vtxos)
	}

	pub async fn force_exit_preview(&self) -> anyhow::Result<ForceExitPreview> {
		let _guard = self.refresh_recovery_lock().await?;
		self.force_exit_preview_locked().await
	}

	async fn force_exit_preview_locked(&self) -> anyhow::Result<ForceExitPreview> {
		let vtxos = self.force_exit_vtxos_locked().await?;
		let mut eligible_ids = Vec::new();
		let mut txids = HashSet::new();
		for v in &vtxos {
			let full = self.get_full_vtxo(v.id()).await?;
			if full.check_standard().is_ok() {
				eligible_ids.push(v.id());
				txids.extend(full.transactions().map(|t| t.tx.compute_txid()));
			}
		}
		Ok(ForceExitPreview {
			vtxos,
			eligible_ids,
			transaction_count: u32::try_from(txids.len())?,
		})
	}

	async fn force_exit_vtxos_locked(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		let snapshot = self.inner.db.round_spend_snapshot().await?;
		let reservations = snapshot.reservations()?; // Also rejects overlapping owners.
		let server_key = self.properties().await?.server_pubkey;
		let exiting = self.exit_mgr().get_exit_vtxo_ids().await;
		let mut candidates = snapshot
			.vtxos
			.iter()
			.filter(|v| v.state == VtxoState::Spendable && !reservations.contains_key(&v.id()))
			.cloned()
			.collect::<Vec<_>>();
        for vtxo in snapshot.vtxos.iter().filter(|v|v.state==VtxoState::Locked {holder:None} && !reservations.contains_key(&v.id()) && !exiting.contains(&v.id())) {
            match self.recovery_held_exit_candidate(vtxo.id()).await {
                Ok(true) => candidates.push(vtxo.clone()),
                Ok(false) => {},
                Err(error) => log::warn!("Recovery-held VTXO {} remains ineligible for Force Exit: {error:#}",vtxo.id()),
            }
        }
		// Scheduled inputs are ordinary candidates only with the existing
		// pre-forfeit proof. A bad owner cannot authorize its inputs or hide others.
		for round in snapshot.rounds.iter().filter(|r| r.is_scheduled_waiting()) {
			let safe = snapshot.movements.iter().any(|m| Some(m.id) == round.movement_id()
				&& m.status == MovementStatus::Pending
				&& m.metadata.get("keychat_refresh_safety_version").and_then(|v| v.as_u64()) == Some(1)
				&& m.metadata.get("keychat_refresh_forfeit_started").and_then(|v| v.as_bool()) == Some(false));
			if !safe {
				candidates.retain(|v| !round.participation.inputs.iter().any(|input| input.id() == v.id()));
			}
		}
		for m in snapshot.movements.iter().filter(|m| {
				(m.status == MovementStatus::Pending
					|| (m.status == MovementStatus::Canceled
						&& m.metadata
							.get("keychat_refresh_exit_intent")
							.and_then(|v| v.as_bool())
							== Some(true)))
					&& m.subsystem.name == Subsystem::ROUND.as_name()
					&& m.subsystem.kind == RoundMovement::Refresh.to_string()
		}) {
			// A live round retains its own inputs. Only waiting scheduled inputs
			// above, or an orphan with a complete exit proof below, may hand off.
			if snapshot.rounds.iter().any(|r| r.movement_id() == Some(m.id)) { continue; }
			let recovery = async {
				let mut recovery_inputs = Vec::new();
				if m.status == MovementStatus::Canceled
					&& m.input_vtxos.iter().all(|id| {
						exiting.contains(id)
							|| snapshot
								.vtxos
								.iter()
								.find(|v| v.id() == *id)
								.is_none_or(|v| {
									matches!(v.state, VtxoState::Spent | VtxoState::Exited)
								})
					}) {
					// Historical completed/handed-off exits do not own new funds.
					return Ok(Vec::new());
				}
				if !has_pre_forfeit_proof(m) {
					return Err(
						crate::RefreshSubmissionRecoveryRequired { movement_id: m.id }.into(),
					);
				}
				let part = exit_participation(m)?;
				ensure!(
					exact_inputs(m, &part, &m.input_vtxos),
					"refresh exit input scope mismatch"
				);
				for input in &part.inputs {
					if m.status == MovementStatus::Canceled
						&& (exiting.contains(&input.id())
							|| snapshot
								.vtxos
								.iter()
								.find(|v| v.id() == input.id())
								.is_none_or(|v| {
									matches!(v.state, VtxoState::Spent | VtxoState::Exited)
								})) {
						continue;
					}
					ensure!(
						server_key == Some(input.server_pubkey()),
						"refresh exit server mismatch"
					);
					let v = snapshot
						.vtxos
						.iter()
						.find(|v| v.id() == input.id())
						.context("refresh exit input missing")?;
					ensure!(
						v.state
							== VtxoState::Locked {
								holder: Some(VtxoLockHolder::from(m.id))
							},
						"refresh exit input is not held by original operation"
					);
					ensure!(
						self.get_full_vtxo(input.id()).await?.serialize() == input.serialize(),
						"refresh exit input differs from local wallet input"
					);
					input
						.check_standard()
						.context("refresh input has no standard exit path")?;
					recovery_inputs.push(v.clone());
				}
				Ok::<_, anyhow::Error>(recovery_inputs)
			}.await;
			match recovery {
				Ok(inputs) => candidates.extend(inputs),
				Err(error) => log::warn!("Refresh {} remains ineligible for Force Exit: {error:#}", m.id),
			}
		}
		candidates.retain(|v| !exiting.contains(&v.id()));
		Ok(candidates)
	}

	/// Record the user's reviewed exit choice before the exit owner takes over.
	/// Refresh inputs stay locked throughout; they never become payment inputs.
	pub async fn start_force_exit(&self, expected_ids: Vec<ark::VtxoId>) -> anyhow::Result<()> {
		let _guard = self.refresh_recovery_lock().await?;
		let preview = self.force_exit_preview_locked().await?;
		let mut candidates = preview
			.vtxos
			.into_iter()
			.filter(|v| preview.eligible_ids.contains(&v.id()))
			.collect::<Vec<_>>();
		let ids = candidates.iter().map(|v| v.id()).collect::<HashSet<_>>();
		ensure!(
			!ids.is_empty()
				&& ids.len() == expected_ids.len()
				&& ids == expected_ids.into_iter().collect(),
			"Ark exit inputs changed; review the exit again"
		);
		let reviewed = ids.iter().copied().collect::<Vec<_>>();
		for round in self.pending_round_states().await? {
			if round.state().is_scheduled_waiting()
				&& round.state().participation().inputs.iter().any(|v| ids.contains(&v.id())) {
				self.inner.db.retire_scheduled_round_for_exit(round.id(), &reviewed).await?;
				let holder = round.state().movement_id().context("scheduled exit owner missing")?;
				for v in &mut candidates {
					if round.state().participation().inputs.iter().any(|input| input.id() == v.id()) {
						v.state = VtxoState::Locked { holder: Some(holder.into()) };
					}
				}
			}
		}
		for m in self.orphan_refresh_movements().await? {
			if !m.input_vtxos.iter().any(|id| ids.contains(id)) { continue; }
			ensure!(
				has_pre_forfeit_proof(&m),
				"refresh has no pre-forfeit exit proof"
			);
			self.inner
				.movements
				.patch_metadata(
					m.id,
					&serde_json::json!({
						"keychat_refresh_exit_intent": true,
					}),
				)
				.await?;
		}
		self.exit_mgr()
			.start_exit_for_reviewed_vtxos(&candidates)
			.await?;
		self.resume_refresh_exits_locked().await
	}

	pub(crate) async fn resume_refresh_exits_locked(&self) -> anyhow::Result<()> {
		for m in self.orphan_refresh_movements().await? {
			if m.metadata
				.get("keychat_refresh_exit_intent")
				.and_then(|v| v.as_bool())
				!= Some(true)
			{
				continue;
			}
			ensure!(has_pre_forfeit_proof(&m), "invalid refresh exit intent");
			let part = exit_participation(&m)?;
			ensure!(
				exact_inputs(&m, &part, &m.input_vtxos),
				"refresh exit intent scope mismatch"
			);
			let inputs = self.inner.db.get_wallet_vtxos(&m.input_vtxos).await?;
			ensure!(
				inputs.len() == part.inputs.len(),
				"refresh exit inputs missing"
			);
			let exiting = self.exit_mgr().get_exit_vtxo_ids().await;
			ensure!(inputs.iter().all(|v| exiting.contains(&v.id())
				|| v.state == VtxoState::Locked { holder: Some(m.id.into()) }),
				"refresh exit input lost its original owner");
			self.exit_mgr().start_exit_for_reviewed_vtxos(&inputs).await?;
			// Do not unlock: exit progress owns these original locked inputs now.
			self.inner
				.movements
				.finish_movement(m.id, MovementStatus::Canceled)
				.await?;
		}
		Ok(())
	}

	pub(crate) async fn refresh_recovery_lock(
		&self,
	) -> anyhow::Result<Box<dyn crate::lock_manager::LockGuard>> {
		self.inner
			.lock_manager
			.lock(
				&format!(
					"{}.{}",
					self.maintenance_instance_id().await?,
					REFRESH_RECOVERY_LOCK
				),
				Duration::from_secs(30),
			)
			.await
	}

	async fn orphan_refresh_movements(&self) -> anyhow::Result<Vec<Movement>> {
		let live = self
			.pending_round_states()
			.await?
			.into_iter()
			.filter_map(|s| s.state().movement_id())
			.collect::<HashSet<_>>();
		Ok(self
			.history()
			.await?
			.into_iter()
			.filter(|m| orphan(m, &live))
			.collect())
	}

	/// Keep notifications even if the status RPC is unavailable. Saving the hint
	/// is independent of recovery, so other mailbox work can continue offline.
	pub(crate) async fn remember_refresh_notification(
		&self,
		unlock_hash: UnlockHash,
	) -> anyhow::Result<()> {
		self.remember_refresh_notification_locked(unlock_hash).await
	}

	async fn remember_refresh_notification_locked(
		&self,
		unlock_hash: UnlockHash,
	) -> anyhow::Result<()> {
		// Only local metadata writes hold this lock. In particular a slow
		// forfeit/status RPC cannot prevent retaining a mailbox hint.
		let _guard = self
			.inner
			.lock_manager
			.lock(
				&format!(
					"{}.round.refresh-hints",
					self.maintenance_instance_id().await?
				),
				Duration::from_secs(5),
			)
			.await?;
		for m in self.orphan_refresh_movements().await? {
			if m.metadata
				.get("keychat_refresh_exit_intent")
				.and_then(|v| v.as_bool())
				== Some(true)
			{
				continue;
			}
			let mut hints: Vec<UnlockHash> = m
				.metadata
				.get("keychat_refresh_notifications")
				.map(|v| serde_json::from_value(v.clone()))
				.transpose()?
				.unwrap_or_default();
			if !hints.contains(&unlock_hash) {
				hints.push(unlock_hash);
				self.inner
					.movements
					.patch_metadata(
						m.id,
						&serde_json::json!({
							"keychat_refresh_notifications": hints,
						}),
					)
					.await?;
			}
		}
		Ok(())
	}

	async fn refresh_notification_checked(
		&self,
		hash: UnlockHash,
	) -> anyhow::Result<()> {
		let _guard = self
			.inner
			.lock_manager
			.lock(
				&format!(
					"{}.round.refresh-hints",
					self.maintenance_instance_id().await?
				),
				Duration::from_secs(5),
			)
			.await?;
		for m in self.orphan_refresh_movements().await? {
			let hints: Vec<UnlockHash> = m
				.metadata
				.get("keychat_refresh_notifications")
				.map(|v| serde_json::from_value(v.clone()))
				.transpose()?
				.unwrap_or_default();
			if !hints.contains(&hash) {
				continue;
			}
			let mut checks = m
				.metadata
				.get("keychat_refresh_notification_checks")
				.and_then(|v| v.as_object())
				.cloned()
				.unwrap_or_default();
			// A reply is untrusted until full recovery validation succeeds. Keep
			// the hint even when this lookup reports a different input scope.
			checks.insert(
				hash.to_string(),
				serde_json::json!(jiff::Timestamp::now().as_second()),
			);
			self.inner
				.movements
				.patch_metadata(
					m.id,
					&serde_json::json!({
						"keychat_refresh_notifications": hints,
						"keychat_refresh_notification_checks": checks,
					}),
				)
				.await?;
		}
		Ok(())
	}

	/// Read only round notifications from bounded historical pages. This has its
	/// own durable scan cursor; it never replays payments or rewinds the mailbox.
	async fn find_historical_refresh_notifications(&self) -> anyhow::Result<()> {
		let orphans = self.orphan_refresh_movements().await?;
		if orphans.is_empty() {
			return Ok(());
		}
		let mut checkpoint = orphans
			.iter()
			.map(|m| {
				m.metadata
					.get("keychat_refresh_history_checkpoint")
					.and_then(|v| v.as_u64())
					.unwrap_or(0)
			})
			.min()
			.unwrap_or(0);
		let (mut srv, _) = self.require_server().await?;
		let auth = self.mailbox_authorization(jiff::Timestamp::now() + Duration::from_secs(60));
		for _ in 0..10 {
			let page = srv
				.mailbox_client
				.read_mailbox(protos::mailbox_server::MailboxRequest {
					mailbox_id: auth.mailbox().serialize(),
					authorization: Some(auth.serialize()),
					checkpoint,
				})
				.await?
				.into_inner();
			let before = checkpoint;
			for msg in page.messages {
				ensure!(
					msg.checkpoint > checkpoint,
					"non-increasing recovery mailbox checkpoint"
				);
				if let Some(
					protos::mailbox_server::mailbox_message::Message::RoundParticipationCompleted(
						m,
					),
				) = msg.message
				{
					if let Ok(hash) = UnlockHash::from_slice(&m.unlock_hash) {
						self.remember_refresh_notification_locked(hash).await?;
					}
				}
				checkpoint = msg.checkpoint;
			}
			if checkpoint == before {
				break;
			}
			for m in &orphans {
				self.inner
					.movements
					.patch_metadata(
						m.id,
						&serde_json::json!({
							"keychat_refresh_history_checkpoint": checkpoint,
						}),
					)
					.await?;
			}
			if !page.have_more {
				break;
			}
		}
		Ok(())
	}

	/// Caller holds the recovery lock, also used by submission, round progress
	/// and exit handoff. A late hint can never resurrect an exit-owned movement.
	pub(crate) async fn recover_refresh_submissions_locked(&self) -> anyhow::Result<()> {
		if self.orphan_refresh_movements().await?.is_empty() {
			return Ok(());
		}
		self.inner.db.round_spend_snapshot().await?.reservations()?;
		if let Err(e) = self.find_historical_refresh_notifications().await {
			warn!("Historical refresh notification lookup unavailable: {e:#}");
		}
		let orphans = self.orphan_refresh_movements().await?;
		let hashes = orphans
			.iter()
			.filter_map(|m| m.metadata.get("keychat_refresh_notifications"))
			.map(|v| serde_json::from_value::<Vec<UnlockHash>>(v.clone()))
			.collect::<Result<Vec<_>, _>>()?
			.into_iter()
			.flatten()
			.collect::<HashSet<_>>();
		let now = jiff::Timestamp::now().as_second();
		let mut hashes = hashes
			.into_iter()
			.map(|hash| {
				let checked = orphans
					.iter()
					.filter_map(|m| {
						m.metadata
							.get("keychat_refresh_notification_checks")
							.and_then(|v| v.get(hash.to_string()))
							.and_then(|v| v.as_i64())
					})
					.min()
					.unwrap_or(0);
				(checked, hash)
			})
			.filter(|(checked, _)| *checked == 0 || now.saturating_sub(*checked) >= 60)
			.collect::<Vec<_>>();
		hashes.sort_by_key(|(checked, _)| *checked);
		if hashes.is_empty() {
			return Ok(());
		}
		let (mut srv, info) = self.require_server().await?;
		ensure!(
			info.network == self.network().await?,
			"refresh recovery network mismatch"
		);
		for (_, hash) in hashes.into_iter().take(16) {
			self.refresh_notification_checked(hash).await?;
			let response = match srv
				.client
				.round_participation_status(protos::RoundParticipationStatusRequest {
					unlock_hash: hash.to_byte_array().to_vec(),
					attestation: RoundParticipationStatusAttestation::new(
						hash, &self.mailbox_keypair(),
					).serialize(),
				})
				.await
			{
				Ok(r) => r.into_inner(),
				Err(e) => {
					warn!("Refresh recovery status unavailable: {e}");
					continue;
				}
			};
			let inputs = match response
				.input_vtxo_ids
				.iter()
				.map(|id| ark::VtxoId::from_slice(id))
				.collect::<Result<Vec<_>, _>>()
			{
				Ok(inputs) => inputs,
				Err(e) => {
					warn!("Invalid refresh recovery input IDs: {e}");
					continue;
				}
			};
			self.refresh_notification_checked(hash).await?;
			let mut matches = Vec::new();
			for m in self.orphan_refresh_movements().await? {
				if m.metadata
					.get("keychat_refresh_exit_intent")
					.and_then(|v| v.as_bool())
					== Some(true)
				{
					continue;
				}
				let Some(value) = m.metadata.get("delegated_participation") else {
					continue;
				};
				let part: RoundParticipation = serde_json::from_value(value.clone())?;
				if exact_inputs(&m, &part, &inputs) {
					matches.push((m, part));
				}
			}
			// Never pick an arbitrary operation when scope is ambiguous.
			if matches.len() != 1 {
				continue;
			}
			let (m, part) = matches.pop().unwrap();
			if response.status != protos::RoundParticipationStatus::RoundPartIssued as i32 {
				continue;
			}
			for input in &part.inputs {
				ensure!(
					input.server_pubkey() == info.server_pubkey,
					"foreign refresh input server"
				);
				self.get_vtxo_key(input)
					.await
					.context("refresh recovery input not owned")?;
				let local = self.get_vtxo_by_id(input.id()).await?;
				ensure!(
					local.state
						== VtxoState::Locked {
							holder: Some(VtxoLockHolder::from(m.id))
						} || local.state == VtxoState::Spendable,
					"refresh recovery input unavailable"
				);
				ensure!(
					self.get_full_vtxo(input.id()).await?.serialize() == input.serialize(),
					"refresh recovery input differs from persisted wallet input"
				);
			}
			let scheduled: Option<BlockHeight> = m
				.metadata
				.get("scheduled_height")
				.map(|v| serde_json::from_value(v.clone()))
				.transpose()?
				.flatten();
			// Chain and local-state failures still abort the pass. Only the
			// untrusted response parsing and validation below are hash-local.
			let tip = self.inner.chain.tip().await?;
			let validate_response = || -> anyhow::Result<()> {
				let funding: Transaction = deserialize(
					response
						.round_funding_tx
						.as_deref()
						.context("refresh recovery funding transaction missing")?,
				)?;
				let outputs = response
					.output_vtxos
					.iter()
					.map(|v| Vtxo::<Full>::deserialize(v))
					.collect::<Result<Vec<_>, _>>()?;
				ensure!(
					outputs.iter().all(|v| v.unlock_hash() == Some(hash)),
					"refresh recovery output unlock hash mismatch"
				);
				check_round_matches_participation(
					&part,
					hash,
					&outputs,
					&funding,
					&info,
					scheduled,
					tip,
					self.inner.config.vtxo_exit_margin,
				)
			};
			if let Err(e) = validate_response() {
				warn!("Invalid refresh recovery response: {e:#}");
				continue;
			}
			let state = RoundState::new_delegated(part, hash, scheduled, Some(m.id));
			// Persist the retryable response before round creation. A write failure
			// keeps both the original pending movement and its notification hint.
			self.inner
				.movements
				.patch_metadata(
					m.id,
					&serde_json::json!({
						"delegated_round_state": crate::persist::models::SerdeRoundState::from(&state),
					}),
				)
				.await?;
			self.inner.db.store_round_state(&state).await?;
		}
		Ok(())
	}
}
