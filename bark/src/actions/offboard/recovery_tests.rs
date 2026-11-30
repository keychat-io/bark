//! Exercises offboard through the shared SQLCipher, RPC and chain fixture.

use super::*;
use crate::actions::offboard::{
	OFFBOARD_RECOVERY_METADATA_KEY, OffboardRecoveryQuoteChanged, OffboardRecoveryState,
	Progress, RegistrationRecovery,
};
use crate::actions::WalletActionId;

async fn split_with_registration_outage(fixture: &Fixture, wallet: &Wallet)
	-> (WalletActionId, ark::VtxoId, Vec<ark::VtxoId>)
{
	let original = fixture.participation(wallet).await.inputs.remove(0);
	fixture.state.recovery_vtxos.lock().insert(original.id(), original.serialize());
	fixture.state.offboard_registration_unavailable.store(true, Ordering::SeqCst);
	let destination = bitcoin::Address::p2tr(
		&SECP, fixture.state.server.x_only_public_key().0, None, bitcoin::Network::Regtest,
	);
	let amount = Amount::from_sat(8_000);
	let quote = wallet.estimate_send_onchain(&destination, amount).await.unwrap();
	assert_eq!(quote.vtxos_spent, vec![original.id()]);
	let id = format!("keychat-btc-{:032x}0000", rand::random::<u128>());
	wallet.start_send_onchain_confirmed(id.clone(), destination, amount, &quote).await.unwrap();
	assert!(wallet.offboard_recovery_status(&id).await.unwrap().is_none());
	assert!(wallet.progress_offboard(&id).await.is_err());
	let checkpoint = wallet.offboard_checkpoint(&id).await.unwrap().unwrap();
	let Progress::ArkoorRegistrationRequired { offboard_vtxo_ids, change_vtxo_ids, recovery } =
		checkpoint.progress else { panic!("signed split checkpoint missing") };
	assert_eq!(recovery, RegistrationRecovery::Failed);
	assert!(!offboard_vtxo_ids.is_empty());
	assert!(!change_vtxo_ids.is_empty());
	assert_eq!(wallet.get_vtxo_by_id(original.id()).await.unwrap().state, VtxoState::Spent);
	let mut split = offboard_vtxo_ids;
	split.extend(change_vtxo_ids);
	split.sort_unstable();
	(id, original.id(), split)
}

#[tokio::test]
async fn offboard_recovery_reconfirms_once_in_fixed_maintenance_and_survives_reopen() {
	let fixture = Fixture::new().await;
	let wallet = fixture.open().await;
	let (id, original, split) = split_with_registration_outage(&fixture, &wallet).await;
	let available = wallet.offboard_recovery_status(&id).await.unwrap().unwrap();
	assert_eq!(available.state, OffboardRecoveryState::Available);
	assert_eq!(available.vtxo_ids, split);
	assert_eq!(available.earliest_expiry_height, 100_100.into());
	assert_eq!(available.safety_height, BlockHeight::new(100_100)
		.saturating_sub(24.into()).saturating_sub(wallet.config().vtxo_exit_margin));
	assert!(!available.automatic_at(100_000.into()));
	assert!(available.automatic_at(available.safety_height));
	let quote = wallet.quote_offboard_recovery(&id).await.unwrap();
	assert_eq!(quote.recoverable_amount, wallet.get_vtxo_by_id(original).await.unwrap().amount());
	assert_eq!(quote.returned_amount(), quote.recoverable_amount - quote.fees.claim_fee);
	assert!(quote.is_economic());

	for _ in 0..2 {
		assert!(wallet.progress_offboard(&id).await.is_err());
		wallet.sync_pending_offboards().await.unwrap();
		assert!(!wallet.offboard_recovery_status(&id).await.unwrap().unwrap().automatic_at(100_000.into()));
	}
	assert!(wallet.start_automatic_offboard_recovery(&id, &quote).await.is_err());
	assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());
	wallet.maintain_pending_offboards().await.unwrap();
	assert!(wallet.offboard_recovery_status(&id).await.unwrap().unwrap().automatic_at(100_000.into()));
	let mut changed = quote.clone();
	changed.fees.claim_fee += Amount::ONE_SAT;
	let error = wallet.start_offboard_recovery(&id, &changed).await.unwrap_err();
	assert!(error.is::<OffboardRecoveryQuoteChanged>());
	assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());
	drop(wallet);

	let wallet = fixture.open().await;
	assert!(wallet.offboard_recovery_status(&id).await.unwrap().unwrap().automatic_at(100_000.into()));
	wallet.start_automatic_offboard_recovery(&id, &quote).await.unwrap();
	assert!(wallet.offboard_checkpoint(&id).await.unwrap().is_none());
	assert!(wallet.exit_mgr().has_all_recorded_exits(&split).await.unwrap());
	assert!(!wallet.exit_mgr().has_recorded_exit(&[original]).await.unwrap());
	let movement = wallet.send_onchain_movement(&id).await.unwrap().unwrap();
	assert_eq!(movement.status, MovementStatus::Failed);
	assert_eq!(movement.effective_balance, bitcoin::SignedAmount::ZERO);
	assert_eq!(movement.sent_to[0].amount, Amount::from_sat(8_000));
	assert!(!movement.metadata.contains_key("offboard_txid"));
	assert!(movement.metadata.contains_key(OFFBOARD_RECOVERY_METADATA_KEY));
	assert_eq!(movement.exited_vtxos.iter().copied().collect::<HashSet<_>>(),
		split.iter().copied().collect());
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert_eq!(fixture.state.offboard_split_cosigns.load(Ordering::SeqCst), 1);
	assert!(fixture.state.offboard_broadcasts.lock().is_empty());
	drop(wallet);

	let wallet = fixture.open().await;
	let completed = wallet.offboard_recovery_for_movement(movement.id).await.unwrap().unwrap();
	assert_eq!(completed.state, OffboardRecoveryState::ExitStarted(quote.clone()));
	assert!(completed.automatic, "automatic authority must survive action retirement");
	assert_eq!(wallet.start_offboard_recovery(&id, &quote).await.unwrap(), quote);
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await.len(), split.len());
}

#[tokio::test]
async fn offboard_partial_exit_handoff_restarts_without_cooperative_registration() {
	let fixture = Fixture::new().await;
	let wallet = fixture.open().await;
	let (id, _, split) = split_with_registration_outage(&fixture, &wallet).await;
	let quote = wallet.quote_offboard_recovery(&id).await.unwrap();
	let sql = rusqlite::Connection::open(fixture.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery").unwrap();
	sql.execute_batch("CREATE TRIGGER fail_second_offboard_exit BEFORE INSERT ON bark_exit_states
		WHEN (SELECT COUNT(*) FROM bark_exit_states) > 0
		BEGIN SELECT RAISE(FAIL, 'injected second exit state write'); END;").unwrap();
	assert!(wallet.start_offboard_recovery(&id, &quote).await.is_err());
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await.len(), 1);
	let accepted = wallet.offboard_recovery_status(&id).await.unwrap().unwrap();
	assert!(!accepted.automatic, "explicit manual authority must survive a partial handoff");
	assert_eq!(accepted.state, OffboardRecoveryState::Starting(quote.clone()));
	let movement = wallet.send_onchain_movement(&id).await.unwrap().unwrap();
	assert_eq!(movement.status, MovementStatus::Pending);
	assert!(movement.exited_vtxos.is_empty());
	sql.execute_batch("DROP TRIGGER fail_second_offboard_exit").unwrap();
	drop(sql);
	drop(wallet);

	fixture.state.offboard_registration_unavailable.store(false, Ordering::SeqCst);
	let wallet = fixture.open().await;
	wallet.maintain_pending_offboards().await.unwrap();
	assert_eq!(wallet.offboard_recovery_status(&id).await.unwrap().unwrap().state,
		OffboardRecoveryState::Starting(quote.clone()));
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	let sql = rusqlite::Connection::open(fixture.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery").unwrap();
	sql.execute_batch("CREATE TRIGGER retain_offboard_checkpoint BEFORE DELETE ON bark_wallet_action_checkpoint
		BEGIN SELECT RAISE(FAIL, 'injected checkpoint retirement failure'); END;").unwrap();
	assert!(wallet.start_offboard_recovery(&id, &quote).await.is_err());
	assert!(wallet.offboard_checkpoint(&id).await.unwrap().is_some());
	assert_eq!(wallet.offboard_recovery_status(&id).await.unwrap().unwrap().state,
		OffboardRecoveryState::ExitStarted(quote));
	assert!(wallet.exit_mgr().has_all_recorded_exits(&split).await.unwrap());
	sql.execute_batch("DROP TRIGGER retain_offboard_checkpoint").unwrap();
	drop(sql);
	drop(wallet);

	let wallet = fixture.open().await;
	wallet.maintain_pending_offboards().await.unwrap();
	assert!(wallet.offboard_checkpoint(&id).await.unwrap().is_none());
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await.len(), split.len());
	assert!(wallet.exit_mgr().has_all_recorded_exits(&split).await.unwrap());
	assert_eq!(wallet.history().await.unwrap().into_iter()
		.filter(|m| m.subsystem.name == Subsystem::EXIT.as_name()).count(), split.len());
}

#[tokio::test]
async fn offboard_safety_height_waits_for_economic_exit_then_progresses() {
	let fixture = Fixture::new().await;
	let wallet = fixture.open().await;
	let (id, _, split) = split_with_registration_outage(&fixture, &wallet).await;
	let available = wallet.offboard_recovery_status(&id).await.unwrap().unwrap();
	fixture.state.tip.store(available.safety_height.to_u32() as usize, Ordering::SeqCst);
	wallet.chain().invalidate_caches().await;
	let high_rate = bitcoin::FeeRate::from_sat_per_vb(500).unwrap();
	wallet.chain().update_fee_rates(Some(high_rate)).await.unwrap();
	let expensive = wallet.quote_offboard_recovery(&id).await.unwrap();
	assert!(!expensive.is_economic());
	let error = wallet.start_automatic_offboard_recovery(&id, &expensive).await.unwrap_err();
	assert!(error.to_string().contains("cost its recoverable value"));
	assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());
	assert_eq!(wallet.offboard_recovery_status(&id).await.unwrap().unwrap().state,
		OffboardRecoveryState::Available);

	wallet.chain().invalidate_caches().await;
	wallet.chain().update_fee_rates(Some(bitcoin::FeeRate::BROADCAST_MIN)).await.unwrap();
	let quote = wallet.quote_offboard_recovery(&id).await.unwrap();
	assert!(quote.is_economic());
	wallet.start_automatic_offboard_recovery(&id, &quote).await.unwrap();
	assert!(wallet.exit_mgr().has_all_recorded_exits(&split).await.unwrap());
}

#[tokio::test]
async fn offboard_fully_signed_checkpoint_broadcasts_original_without_exit() {
	let fixture = Fixture::new().await;
	let wallet = fixture.open().await;
	let (id, _, vtxo_ids) = split_with_registration_outage(&fixture, &wallet).await;
	let mut action = wallet.offboard_checkpoint(&id).await.unwrap().unwrap();
	let movement = wallet.send_onchain_movement(&id).await.unwrap().unwrap();
	let mut original = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
		.txdata.remove(0);
	original.input[0].witness.push([1, 2, 3]);
	action.progress = Progress::ReadyForBroadcast {
		offboard_vtxo_ids: vtxo_ids,
		signed_offboard_tx: original.clone(),
		movement_id: movement.id,
	};
	wallet.inner.db.upsert_wallet_action_checkpoint(&id, &action.into()).await.unwrap();
	assert!(wallet.offboard_recovery_status(&id).await.unwrap().is_none());
	assert!(wallet.quote_offboard_recovery(&id).await.is_err());
	wallet.maintain_pending_offboards().await.unwrap();
	let checkpoint = wallet.offboard_checkpoint(&id).await.unwrap().unwrap();
	assert!(matches!(checkpoint.progress, Progress::AwaitingConfirmations { offboard_tx, .. }
		if offboard_tx == original));
	assert_eq!(&*fixture.state.offboard_broadcasts.lock(),
		&[bitcoin::consensus::encode::serialize_hex(&original)]);
	assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());
}
