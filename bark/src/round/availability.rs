//! Input-scoped round reservations, derived from the existing durable owners.
use std::collections::{HashMap, HashSet};

use super::RoundState;
use crate::movement::{Movement, MovementId, MovementStatus};
use crate::subsystem::RoundMovement;
use crate::vtxo::{VtxoLockHolder, VtxoState, WalletVtxo};
use crate::{RefreshSubmissionRecoveryRequired, Wallet};
use anyhow::Context;
use ark::VtxoId;
use bitcoin::Amount;

pub struct RoundSpendSnapshot {
	pub vtxos: Vec<WalletVtxo>,
	pub rounds: Vec<RoundState>,
	pub movements: Vec<Movement>,
	/// Durable exit owners, excluding user-canceled attempts.
	pub exiting: HashSet<VtxoId>,
}

pub struct RoundSpendableBalance {
	pub vtxos: Vec<WalletVtxo>,
	pub pending: Amount,
	pub active: bool,
	pub recovery_required: bool,
}

impl RoundSpendSnapshot {
	pub(crate) fn canceled_exit_inputs(&self, m: &Movement) -> anyhow::Result<Vec<&WalletVtxo>> {
		if m.status != MovementStatus::Canceled || m.subsystem.kind != RoundMovement::Refresh.to_string()
			|| m.metadata.get("keychat_refresh_exit_intent").and_then(|v| v.as_bool()) != Some(true) {
			return Ok(Vec::new());
		}
		let mut held = Vec::new();
		for id in &m.input_vtxos {
			if self.exiting.contains(id) { continue; }
			let Some(v) = self.vtxos.iter().find(|v| v.id() == *id) else { continue; };
			if matches!(v.state, VtxoState::Spent | VtxoState::Exited) { continue; }
			anyhow::ensure!(v.state == VtxoState::Locked { holder: Some(VtxoLockHolder::from(m.id)) },
				"canceled refresh exit input lost its original reservation");
			held.push(v);
		}
		Ok(held)
	}
	fn reserve(
		map: &mut HashMap<VtxoId, Option<MovementId>>,
		id: VtxoId,
		owner: Option<MovementId>,
	) -> anyhow::Result<()> {
		if let Some(previous) = map.insert(id, owner) {
			anyhow::ensure!(previous == owner, "conflicting round reservation owners");
		}
		Ok(())
	}

	/// Include legacy delegated inputs whose database state still says Spendable.
	/// A successful movement may precede removal of the round record: the round
	/// remains the owner until done, preventing old/new output double counting.
	pub(crate) fn reservations(&self) -> anyhow::Result<HashMap<VtxoId, Option<MovementId>>> {
		let mut reserved = HashMap::new();
		for round in &self.rounds {
			if round.pending_balance() == Amount::ZERO {
				continue;
			}
			for input in &round.participation.inputs {
				Self::reserve(&mut reserved, input.id(), round.movement_id())?;
			}
			for output in &round.new_vtxos {
				Self::reserve(&mut reserved, output.id(), round.movement_id())?;
			}
		}
		for movement in self.movements.iter().filter(|m| {
			!self.rounds.iter().any(|r| r.is_scheduled_waiting() && r.movement_id() == Some(m.id))
				&& m.subsystem.kind == RoundMovement::Refresh.to_string()
				&& m.status == MovementStatus::Pending
				&& m.metadata
					.get("refresh_submission_rejected")
					.and_then(|v| v.as_bool())
					!= Some(true)
		}) {
			if movement.input_vtxos.is_empty() {
				return Err(RefreshSubmissionRecoveryRequired {
					movement_id: movement.id,
				}
				.into());
			}
			for id in &movement.input_vtxos {
				Self::reserve(&mut reserved, *id, Some(movement.id))?;
			}
		}
		for movement in &self.movements {
			for v in self.canceled_exit_inputs(movement)? {
				Self::reserve(&mut reserved, v.id(), Some(movement.id))?;
			}
		}
		Ok(reserved)
	}

	pub fn balance(self) -> anyhow::Result<RoundSpendableBalance> {
		let reserved = self.reservations()?;
		let live = self
			.rounds
			.iter()
			.filter_map(|r| r.movement_id())
			.collect::<HashSet<_>>();
		let mut pending = self
			.rounds
			.iter()
			.map(|r| r.pending_balance())
			.sum::<Amount>();
		let mut recovery_required = false;
		let mut active = pending != Amount::ZERO;
		for movement in self.movements.iter().filter(|m| {
			m.subsystem.kind == RoundMovement::Refresh.to_string()
				&& m.status == MovementStatus::Pending
				&& m.metadata
					.get("refresh_submission_rejected")
					.and_then(|v| v.as_bool())
					!= Some(true)
				&& !live.contains(&m.id)
		}) {
			active = true;
			recovery_required = true;
			let mut inputs = Amount::ZERO;
			for id in &movement.input_vtxos {
				let v = self
					.vtxos
					.iter()
					.find(|v| v.id() == *id)
					.context("refresh input missing; cannot establish reservation scope")?;
				inputs = inputs
					.checked_add(v.amount())
					.context("refresh amount overflow")?;
			}
			pending = pending
				.checked_add(
					inputs
						.checked_sub(movement.offchain_fee)
						.context("refresh fee exceeds input amount")?,
				)
				.context("refresh amount overflow")?;
		}
		for movement in &self.movements {
			let held = self.canceled_exit_inputs(movement)?;
			if !held.is_empty() {
				active = true;
				recovery_required = true;
				for v in held {
					pending = pending.checked_add(v.amount()).context("refresh exit amount overflow")?;
				}
			}
		}
		let vtxos = self
			.vtxos
			.into_iter()
			.filter(|v| v.state == VtxoState::Spendable && !reserved.contains_key(&v.id()))
			.collect();
		Ok(RoundSpendableBalance {
			vtxos,
			pending,
			active,
			recovery_required,
		})
	}
}

impl Wallet {
	pub async fn round_spendable_balance(&self) -> anyhow::Result<RoundSpendableBalance> {
		self.inner.db.round_spend_snapshot().await?.balance()
	}

	/// Display reads must not wait for an exit manager progressing chain work.
	pub async fn local_round_spendable_balance(&self) -> anyhow::Result<RoundSpendableBalance> {
		let snapshot = self.inner.db.round_spend_snapshot().await?;
		let exiting = snapshot.exiting.clone();
		// Keep exit inputs in the snapshot for reservation checks, and exclude
		// them from the resulting display candidates.
		let mut balance = snapshot.balance()?;
		balance.vtxos.retain(|vtxo| !exiting.contains(&vtxo.id()));
		Ok(balance)
	}

	pub(crate) async fn check_round_input_reservations(
		&self,
		ids: &[VtxoId],
		holder: Option<&VtxoLockHolder>,
	) -> anyhow::Result<()> {
		let snapshot = self.inner.db.round_spend_snapshot().await?;
		let reserved = snapshot.reservations()?;
		for id in ids {
			if let Some(owner) = reserved.get(id) {
				let same_owner =
					owner.is_some_and(|mid| holder == Some(&VtxoLockHolder::from(mid)));
				anyhow::ensure!(same_owner, "VTXO is reserved by a round");
			}
		}
		Ok(())
	}
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
	use super::*;
	use crate::movement::{update::MovementUpdate, MovementSubsystem};
	use crate::persist::{sqlite::SqliteClient, BarkPersister};
	use crate::subsystem::Subsystem;
	use crate::vtxo::VtxoStateKind;
	use bitcoin::hashes::Hash;
	use ark::test_util::VTXO_VECTORS;

	async fn pending(db: &SqliteClient) -> MovementId {
		let id = db
			.create_new_movement(
				MovementStatus::Pending,
				&MovementSubsystem {
					name: Subsystem::ROUND.as_name().into(),
					kind: RoundMovement::Refresh.to_string(),
				},
				jiff::Timestamp::now(),
				None,
			)
			.await
			.unwrap();
		let mut movement = db.get_movement_by_id(id).await.unwrap();
		MovementUpdate::new()
			.consumed_vtxos([&VTXO_VECTORS.board_vtxo])
			.fee(Amount::from_sat(20))
			.apply_to(&mut movement, jiff::Timestamp::now());
		db.update_movement(&movement).await.unwrap();
		id
	}

	#[tokio::test]
	async fn scheduled_waiting_balance_counts_original_inputs_once_and_preserves_payment_locks() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("waiting.db");
		let db = SqliteClient::open_with_key(&path, "pw:synthetic-scheduled-balance").unwrap();
		let input = &VTXO_VECTORS.board_vtxo;
		db.store_vtxos(&[(input, &VtxoState::Spendable)]).await.unwrap();
		let movement = pending(&db).await;
		db.update_vtxo_states_checked(&[input.id()], VtxoState::Locked { holder: Some(movement.into()) }, &[VtxoStateKind::Spendable]).await.unwrap();
		let mut round = RoundState::new_delegated(
			super::super::RoundParticipation {
				inputs: vec![input.clone()],
				outputs: vec![ark::VtxoRequest {
					policy: input.policy().clone(), amount: input.amount() - Amount::from_sat(20),
				}],
				unblinded_mailbox_id: None,
			},
			super::super::UnlockHash::hash(&[42; 32]), Some(100.into()), Some(movement),
		);
		round.scheduled_waiting = true;
		let round_id = db.store_round_state(&round).await.unwrap();
		drop(db);
		let db = SqliteClient::open_with_key(&path, "pw:synthetic-scheduled-balance").unwrap();
		let balance = db.round_spend_snapshot().await.unwrap().balance().unwrap();
		assert_eq!(balance.vtxos.iter().map(|v| v.amount()).sum::<Amount>(), input.amount());
		assert_eq!(balance.pending, Amount::ZERO);
		assert!(!balance.active && !balance.recovery_required);
		// A different operation can hold the original input; waiting must not
		// make a payment lock spendable or count an expected refresh output.
		db.update_vtxo_states_checked(&[input.id()], VtxoState::Locked { holder: None }, &[VtxoStateKind::Spendable]).await.unwrap();
		let balance = db.round_spend_snapshot().await.unwrap().balance().unwrap();
		assert!(balance.vtxos.is_empty());
		assert_eq!(balance.pending, Amount::ZERO);
		// Revoking explicit waiting evidence restores the original pending
		// reservation and expected-output accounting.
		let mut m = db.get_movement_by_id(movement).await.unwrap();
		m.metadata.insert("keychat_refresh_exit_intent".into(), serde_json::json!(true));
		db.update_movement(&m).await.unwrap();
		assert!(db.activate_scheduled_round(round_id, movement).await.is_err());
		assert!(db.get_round_state_by_id(round_id).await.unwrap().unwrap().state().is_scheduled_waiting());
		assert_eq!(db.get_wallet_vtxo(input.id()).await.unwrap().unwrap().state, VtxoState::Locked { holder: None });
		m.metadata.remove("keychat_refresh_exit_intent");
		db.update_movement(&m).await.unwrap();
		db.activate_scheduled_round(round_id, movement).await.unwrap();
		let balance = db.round_spend_snapshot().await.unwrap().balance().unwrap();
		assert!(balance.vtxos.is_empty() && balance.active);
		assert_eq!(balance.pending, input.amount() - Amount::from_sat(20));
	}
	#[tokio::test]
	async fn scoped_refresh_survives_sqlcipher_reopen_and_tracks_unrelated_payments() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("wallet.db");
		let key = format!("raw:{}", "42".repeat(32));
		let db = SqliteClient::open_with_key(&path, &key).unwrap();
		let a = &VTXO_VECTORS.board_vtxo;
		let b = &VTXO_VECTORS.round1_vtxo;
		let c = &VTXO_VECTORS.round2_vtxo;
		db.store_vtxos(&[(a, &VtxoState::Spendable), (b, &VtxoState::Spendable)])
			.await
			.unwrap();
		pending(&db).await;
		drop(db);
		let db = SqliteClient::open_with_key(&path, &key).unwrap();
		// Legacy/ambiguous input A is still labelled Spendable on disk.
		let balance = db.round_spend_snapshot().await.unwrap().balance().unwrap();
		assert_eq!(
			balance.vtxos.iter().map(|v| v.id()).collect::<Vec<_>>(),
			vec![b.id()]
		);
		assert_eq!(balance.pending, a.amount() - Amount::from_sat(20));
		assert!(balance.active && balance.recovery_required);
		db.update_vtxo_state_checked(b.id(), VtxoState::Spent, &[VtxoStateKind::Spendable])
			.await
			.unwrap();
		assert!(db
			.round_spend_snapshot()
			.await
			.unwrap()
			.balance()
			.unwrap()
			.vtxos
			.is_empty());
		db.store_vtxos(&[(c, &VtxoState::Spendable)]).await.unwrap();
		let balance = db.round_spend_snapshot().await.unwrap().balance().unwrap();
		assert_eq!(
			balance.vtxos.iter().map(|v| v.id()).collect::<Vec<_>>(),
			vec![c.id()]
		);
		assert_eq!(balance.pending, a.amount() - Amount::from_sat(20));
	}

	#[tokio::test]
	async fn competing_input_batches_have_one_owner_and_no_partial_reservation() {
		let dir = tempfile::tempdir().unwrap();
		let db = SqliteClient::open_with_key(
			dir.path().join("wallet.db"),
			format!("raw:{}", "43".repeat(32)),
		)
		.unwrap();
		let a = &VTXO_VECTORS.board_vtxo;
		let b = &VTXO_VECTORS.round1_vtxo;
		db.store_vtxos(&[(a, &VtxoState::Spendable), (b, &VtxoState::Spendable)])
			.await
			.unwrap();
		let refresh = VtxoState::Locked {
			holder: Some(VtxoLockHolder::Action {
				id: "refresh".into(),
			}),
		};
		let pay = VtxoState::Locked {
			holder: Some(VtxoLockHolder::Action {
				id: "payment".into(),
			}),
		};
		let ids = [a.id()];
		let (r, p) = tokio::join!(
			db.update_vtxo_states_checked(&ids, refresh.clone(), &[VtxoStateKind::Spendable]),
			db.update_vtxo_states_checked(&ids, pay.clone(), &[VtxoStateKind::Spendable]),
		);
		assert_ne!(r.is_ok(), p.is_ok());
		let loser = if r.is_ok() { pay } else { refresh };
		assert!(db
			.update_vtxo_states_checked(&[b.id(), a.id()], loser, &[VtxoStateKind::Spendable])
			.await
			.is_err());
		assert_eq!(
			db.get_wallet_vtxo(b.id()).await.unwrap().unwrap().state,
			VtxoState::Spendable
		);
	}

	#[tokio::test]
	async fn live_round_counts_net_outputs_once_through_success() {
		let dir = tempfile::tempdir().unwrap();
		let db = SqliteClient::open_with_key(
			dir.path().join("wallet.db"),
			format!("raw:{}", "45".repeat(32)),
		)
		.unwrap();
		let a = &VTXO_VECTORS.board_vtxo;
		let b = &VTXO_VECTORS.round1_vtxo;
		let c = &VTXO_VECTORS.round2_vtxo;
		db.store_vtxos(&[
			(a, &VtxoState::Spendable),
			(b, &VtxoState::Spendable),
			(c, &VtxoState::Spendable),
		])
		.await
		.unwrap();
		let mid = pending(&db).await;
		let mut round = RoundState::new_interactive(
			super::super::RoundParticipation {
				inputs: vec![a.clone()],
				outputs: vec![ark::VtxoRequest {
					amount: c.amount(),
					policy: c.policy().clone(),
				}],
				unblinded_mailbox_id: None,
			},
			Some(mid),
		);
		round.new_vtxos = vec![c.clone()];
		db.store_round_state(&round).await.unwrap();
		// persist_round_success can store C before marking A spent and the round done.
		let balance = db.round_spend_snapshot().await.unwrap().balance().unwrap();
		assert_eq!(balance.pending, c.amount());
		assert_eq!(
			balance.vtxos.iter().map(|v| v.id()).collect::<Vec<_>>(),
			vec![b.id()]
		);
		assert!(!balance.recovery_required);
		db.update_vtxo_state_checked(a.id(), VtxoState::Spent, &[VtxoStateKind::Spendable])
			.await
			.unwrap();
		let mut movement = db.get_movement_by_id(mid).await.unwrap();
		movement.status = MovementStatus::Successful;
		db.update_movement(&movement).await.unwrap();
		let mut snapshot = db.round_spend_snapshot().await.unwrap();
		snapshot.rounds[0].done = true;
		let balance = snapshot.balance().unwrap();
		assert_eq!(balance.pending, Amount::ZERO);
		assert!(!balance.active);
		assert_eq!(balance.vtxos.len(), 2);
		assert!(balance.vtxos.iter().any(|v| v.id() == c.id()));
	}

	#[tokio::test]
	async fn rejected_attempt_releases_logical_scope_but_conflicting_owners_fail_closed() {
		let dir = tempfile::tempdir().unwrap();
		let db = SqliteClient::open_with_key(
			dir.path().join("wallet.db"),
			format!("raw:{}", "46".repeat(32)),
		)
		.unwrap();
		let a = &VTXO_VECTORS.board_vtxo;
		db.store_vtxos(&[(a, &VtxoState::Spendable)]).await.unwrap();
		let first = pending(&db).await;
		pending(&db).await;
		assert!(db.round_spend_snapshot().await.unwrap().balance().is_err());
		let mut rejected = db.get_movement_by_id(first).await.unwrap();
		rejected.metadata.insert(
			"refresh_submission_rejected".into(),
			serde_json::json!(true),
		);
		db.update_movement(&rejected).await.unwrap();
		let balance = db.round_spend_snapshot().await.unwrap().balance().unwrap();
		assert!(balance.vtxos.is_empty());
		assert_eq!(balance.pending, a.amount() - Amount::from_sat(20));
		// Once every outstanding attempt is explicitly rejected, a new selection
		// may reuse an unlocked input. An ambiguous pending attempt never does.
		for mut movement in db.get_all_movements().await.unwrap() {
			movement.metadata.insert(
				"refresh_submission_rejected".into(),
				serde_json::json!(true),
			);
			db.update_movement(&movement).await.unwrap();
		}
		let balance = db.round_spend_snapshot().await.unwrap().balance().unwrap();
		assert_eq!(balance.vtxos.len(), 1);
		assert_eq!(balance.pending, Amount::ZERO);
		assert!(!balance.active);
	}

	#[tokio::test]
	async fn unknown_refresh_scope_fails_closed() {
		let dir = tempfile::tempdir().unwrap();
		let db = SqliteClient::open_with_key(
			dir.path().join("wallet.db"),
			format!("raw:{}", "44".repeat(32)),
		)
		.unwrap();
		db.create_new_movement(
			MovementStatus::Pending,
			&MovementSubsystem {
				name: Subsystem::ROUND.as_name().into(),
				kind: RoundMovement::Refresh.to_string(),
			},
			jiff::Timestamp::now(),
			None,
		)
		.await
		.unwrap();
		assert!(db.round_spend_snapshot().await.unwrap().balance().is_err());
	}
}
