use super::*;
use ark::lightning::Preimage;
use crate::actions::WalletActionCheckpoint;
use crate::actions::lightning::{pay, receive};
use crate::movement::MovementDestination;
use crate::subsystem::{LightningMovement, LightningReceiveMovement, LightningSendMovement};
use crate::{LightningRecoveryDirection, LightningRecoveryStatus};

async fn test_htlc(
	fixture: &Fixture, policy: VtxoPolicy,
) -> ark::Vtxo<ark::vtxo::Full> {
	let (funding, board) = ark::test_util::dummy::DummyTestVtxoSpec {
		amount: Amount::from_sat(11_000),
		fee: Amount::from_sat(1_000),
		expiry_height: 101_000.into(),
		exit_delta: 24.into(),
		user_keypair: fixture.state.user_cosign,
		server_keypair: fixture.state.server,
	}.build();
	let vtxo = ark::arkoor::ArkoorBuilder::new_with_checkpoint(
		board,
		vec![ark::arkoor::ArkoorDestination { total_amount: Amount::from_sat(10_000), policy }],
		vec![],
	).unwrap().cosign_both(&fixture.state.user_cosign, &fixture.state.server)
		.unwrap().build_signed_vtxos().remove(0);
	vtxo.validate(&funding).unwrap();
	fixture.state.chain_txs.lock().insert(format!("/tx/{}/raw", funding.compute_txid()),
		bitcoin::consensus::serialize(&funding));
	fixture.state.recovery_vtxos.lock().insert(vtxo.id(), vtxo.serialize());
	vtxo
}

#[tokio::test]
async fn lightning_send_recovery_requires_next_maintenance_or_the_tree_safety_height() {
	let fixture = Fixture::new().await;
	let wallet = fixture.open().await;
	let checkpoint: WalletActionCheckpoint = serde_json::from_str(include_str!(
		"../../../tests/fixtures/bark-0.7.0/lightning.json",
	)).unwrap();
	let mut send = checkpoint.into_lightning_send().unwrap();
	let hash = send.invoice.payment_hash();
	let (key, _) = wallet.derive_store_next_keypair().await.unwrap();
	send.htlc_key = key.public_key();
	send.htlc_expiry = 100_072.into();
	send.payment_amount = Amount::from_sat(9_990);
	let htlc = test_htlc(&fixture, VtxoPolicy::new_server_htlc_send(
		send.htlc_key, hash, send.htlc_expiry,
	)).await;
	let action_id = send.id();
	let mid = wallet.inner.movements.get_or_create_movement_with_action(
		Subsystem::LIGHTNING_SEND, LightningSendMovement::Send.to_string(), &action_id,
		MovementUpdate::new().metadata(LightningMovement::metadata(hash, [&htlc], None)),
	).await.unwrap();
	send.progress = pay::Progress::RevocableHtlcs {
		htlcs: pay::Htlcs {
			vtxo_ids: vec![htlc.id()], movement_id: mid, mailbox_id: wallet.mailbox_identifier(),
		},
		revocation: pay::Revocation { key: key.public_key() },
	};
	wallet.store_locked_vtxos(&[htlc], Some(VtxoLockHolder::Action { id: action_id.clone() }))
		.await.unwrap();
	wallet.inner.db.upsert_wallet_action_checkpoint(&action_id, &send.into()).await.unwrap();

	wallet.maintain_pending_lightning_sends().await.unwrap();
	let candidate = wallet.lightning_recovery(mid).await.unwrap().unwrap();
	assert!(!candidate.auto_ready, "first failed revocation is not a reconfirmation");
	assert_eq!(candidate.earliest_expiry_height, 100_072.into());
	assert_eq!(candidate.safety_height, 100_940.into());

	fixture.state.tip.store(100_073, Ordering::SeqCst);
	wallet.chain().invalidate_caches().await;
	wallet.chain().tip().await.unwrap();
	wallet.sync_pending_lightning_send_vtxos().await.unwrap();
	assert!(!wallet.lightning_recovery(mid).await.unwrap().unwrap().auto_ready,
		"passing the refund opening and passive synchronization do not confirm recovery");

	fixture.state.tip.store(100_940, Ordering::SeqCst);
	wallet.chain().invalidate_caches().await;
	wallet.chain().tip().await.unwrap();
	assert!(wallet.lightning_recovery(mid).await.unwrap().unwrap().auto_ready);

	fixture.state.tip.store(100_075, Ordering::SeqCst);
	wallet.chain().invalidate_caches().await;
	wallet.chain().tip().await.unwrap();
	assert!(!wallet.lightning_recovery(mid).await.unwrap().unwrap().auto_ready);
	wallet.maintain_pending_lightning_sends().await.unwrap();
	drop(wallet);
	let wallet = fixture.open().await;
	assert!(wallet.lightning_recovery(mid).await.unwrap().unwrap().auto_ready,
		"the independent reconfirmation survives reopening");
	assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());
}

fn receive_invoice(preimage: Preimage) -> lightning_invoice::Bolt11Invoice {
	use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
	let secp = bitcoin::secp256k1::Secp256k1::new();
	let key = bitcoin::secp256k1::SecretKey::from_slice(&[2; 32]).unwrap();
	InvoiceBuilder::new(Currency::Regtest)
		.description("test Lightning receive".into())
		.payment_hash(preimage.compute_payment_hash().to_sha256_hash())
		.payment_secret(PaymentSecret([42; 32]))
		.amount_milli_satoshis(10_000_000)
		.duration_since_epoch(Duration::from_secs(1_700_000_000))
		.min_final_cltv_expiry_delta(144)
		.build_signed(|message| secp.sign_ecdsa_recoverable(message, &key)).unwrap()
}

async fn setup_receive(
	fixture: &Fixture, wallet: &Wallet, preimage: Preimage, destination: Option<ark::Address>,
) -> (MovementId, ark::Vtxo<ark::vtxo::Full>) {
	let hash = preimage.compute_payment_hash();
	let (key, key_index) = wallet.derive_store_next_keypair().await.unwrap();
	let htlc = test_htlc(fixture, VtxoPolicy::new_server_htlc_recv(
		key.public_key(), hash, 100_250.into(), 8.into(),
	)).await;
	let invoice = receive_invoice(preimage);
	let action_id = receive::ln_recv_action_id(hash);
	let mid = wallet.inner.movements.get_or_create_movement_with_action(
		Subsystem::LIGHTNING_RECEIVE, LightningReceiveMovement::Receive.to_string(), &action_id,
		MovementUpdate::new().metadata(LightningMovement::metadata(hash, [&htlc], None))
			.received_on([MovementDestination::new(invoice.clone().into(), Amount::from_sat(10_000))]),
	).await.unwrap();
	let recv = receive::LightningReceive {
		invoice, payment_hash: hash, payment_preimage: preimage, htlc_recv_cltv_delta: 250.into(),
		anti_dos_token: None, claim_destination: destination, key_index, claim_attempts: 0,
		claim_refused: false, disclosure_pending: false, recovery_eligibility_observed: false,
		progress: receive::Progress::HtlcsReady(receive::Htlcs {
			vtxo_ids: vec![htlc.id()], movement_id: mid,
		}),
	};
	wallet.store_locked_vtxos(&[htlc.clone()], Some(VtxoLockHolder::Action { id: action_id.clone() }))
		.await.unwrap();
	wallet.inner.db.upsert_wallet_action_checkpoint(&action_id, &recv.into()).await.unwrap();
	(mid, htlc)
}

#[tokio::test]
async fn lightning_receive_refusal_hands_off_only_the_exact_disclosed_htlc() {
	let fixture = Fixture::new().await;
	let wallet = fixture.open().await;
	let preimage = Preimage::try_from(vec![25; 32]).unwrap();
	let hash = preimage.compute_payment_hash();
	let action_id = receive::ln_recv_action_id(hash);
	let (mid, htlc) = setup_receive(&fixture, &wallet, preimage, None).await;
	let htlc_id = htlc.id();
	assert!(wallet.lightning_recovery(mid).await.unwrap().is_none());
	assert_eq!(wallet.lightning_receive_preimage(hash).await.unwrap(), None);

	let error = wallet.try_claim_lightning_receive(hash, false).await.unwrap_err();
	assert!(error.to_string().contains("cooperative claim refused"), "{error:#}");
	let candidate = wallet.lightning_recovery(mid).await.unwrap().unwrap();
	assert!(candidate.auto_ready);
	assert_eq!(candidate.vtxo_ids, vec![htlc_id]);
	assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty(),
		"read and offchain-only action drives do not start an exit");
	assert!(wallet.inner.db.get_settled_lightning_receive(hash).await.unwrap().is_none());
	let (balance, _, _) = wallet.local_balance().await.unwrap();
	assert_eq!(balance.claimable_lightning_receive, Amount::from_sat(10_000));
	assert_eq!(balance.pending_exit, Amount::ZERO);

	let entry = wallet.lightning_receive_checkpoint(hash).await.unwrap().unwrap();
	let delivery = receive::LightningReceive {
		progress: receive::Progress::Delivering(receive::Delivery { vtxos: vec![], movement_id: mid }),
		..entry.clone()
	};
	wallet.inner.db.upsert_wallet_action_checkpoint(&action_id, &delivery.into()).await.unwrap();
	assert!(wallet.lightning_recovery(mid).await.unwrap().is_none());
	wallet.inner.db.upsert_wallet_action_checkpoint(&action_id, &entry.into()).await.unwrap();

	// All parents are already confirmed in this fixture so no Bitcoin fee wallet is needed.
	for item in htlc.transactions() {
		let txid = item.tx.compute_txid();
		fixture.state.chain_txs.lock().insert(format!("/tx/{txid}"), serde_json::to_vec(&serde_json::json!({
			"txid": txid, "version": 2, "locktime": 0, "vin": [], "vout": [],
			"size": 0, "weight": 0, "fee": 0, "status": {
				"confirmed": true, "block_height": 99_990,
				"block_hash": bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).block_hash(),
			}
		})).unwrap());
	}
	fixture.state.chain_txs.lock().insert(
		format!("/tx/{}/outspend/{}", htlc.point().txid, htlc.point().vout),
		br#"{"spent":false}"#.to_vec(),
	);
	let fee = wallet.estimate_emergency_exit_fee_with_funding(&candidate.vtxo_ids, None, None)
		.await.unwrap();
	assert!(fee.fundable);
	let mut stale = fee.clone();
	stale.claim_fee += Amount::ONE_SAT;
	assert!(wallet.start_lightning_recovery_exit(&candidate, &stale).await.unwrap_err()
		.downcast_ref::<crate::LightningRecoveryQuoteChanged>().is_some());
	assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());

	let sql = rusqlite::Connection::open(fixture.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery").unwrap();
	sql.execute_batch("CREATE TRIGGER fail_lightning_exit BEFORE INSERT ON bark_exit_states
		BEGIN SELECT RAISE(FAIL, 'injected Lightning exit write'); END;").unwrap();
	let error = wallet.start_automatic_lightning_recovery_exit(&candidate, &fee).await.unwrap_err();
	assert!(format!("{error:#}").contains("injected Lightning exit write"));
	assert_eq!(wallet.committed_lightning_recovery_ids().await.unwrap(), vec![htlc_id]);
	assert_eq!(wallet.lightning_receive_preimage(hash).await.unwrap(), Some(preimage));
	assert!(wallet.lightning_receive_checkpoint(hash).await.unwrap().is_some());
	sql.execute_batch("DROP TRIGGER fail_lightning_exit").unwrap();
	drop(sql);
	drop(wallet);

	let wallet = fixture.open().await;
	let accepted = wallet.lightning_recovery(mid).await.unwrap().unwrap();
	assert_eq!(accepted.status, LightningRecoveryStatus::Starting);
	assert!(accepted.automatic, "automatic authority must survive a partial handoff");
	assert_eq!(accepted.reviewed_fee, Some(fee.clone()));
	wallet.resume_lightning_recovery_exit(&accepted).await.unwrap();
	assert!(wallet.lightning_receive_checkpoint(hash).await.unwrap().is_none());
	assert!(wallet.committed_lightning_recovery_ids().await.unwrap().is_empty());
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await, vec![htlc_id]);
	drop(wallet);

	let wallet = fixture.open().await;
	let recovered = wallet.lightning_recovery_by_hash(LightningRecoveryDirection::Receive, hash)
		.await.unwrap().unwrap();
	assert_eq!(recovered.status, LightningRecoveryStatus::ExitStarted);
	assert!(recovered.automatic, "automatic authority must survive action retirement");
	assert_eq!(recovered.reviewed_fee, Some(fee));
	assert!(wallet.owns_lightning_receive_recovery(&recovered).await.unwrap());
	assert_eq!(recovered.receive_claim_deadline, Some(100_250.into()));
	assert_eq!(wallet.lightning_receive_preimage(hash).await.unwrap(), Some(preimage));
	assert!(wallet.lightning_receive_state(hash).await.is_err());
	let (balance, _, _) = wallet.local_balance().await.unwrap();
	assert_eq!(balance.claimable_lightning_receive, Amount::ZERO);
	assert_eq!(balance.pending_exit, Amount::from_sat(10_000));
	wallet.resume_lightning_recovery_exit(&recovered).await.unwrap();
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await, vec![htlc_id]);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
}

#[tokio::test]
async fn lightning_receive_cooperative_claim_and_delivery_preserve_settlement_proof() {
	let fixture = Fixture::new().await;
	fixture.state.lightning_claim_accepted.store(true, Ordering::SeqCst);
	for (preimage_byte, external) in [(29_u8, false), (30_u8, true)] {
		let wallet = fixture.open().await;
		let preimage = Preimage::try_from(vec![preimage_byte; 32]).unwrap();
		let hash = preimage.compute_payment_hash();
		let destination = external.then(|| {
			let external_key = fixture.state.user_cosign;
			let server = fixture.state.server.public_key();
			ark::Address::builder().testnet(true).server_pubkey(server)
				.pubkey_policy(external_key.public_key())
				.mailbox(server, wallet.mailbox_identifier(), &external_key).unwrap()
				.into_address().unwrap()
		});
		let (mid, _) = setup_receive(&fixture, &wallet, preimage, destination).await;
		if external {
			fixture.state.lightning_delivery_unavailable.store(true, Ordering::SeqCst);
			wallet.try_claim_lightning_receive(hash, false).await.unwrap_err();
			let checkpoint = wallet.lightning_receive_checkpoint(hash).await.unwrap().unwrap();
			assert!(matches!(checkpoint.progress, receive::Progress::Delivering(_)));
			assert!(wallet.lightning_recovery(mid).await.unwrap().is_none());
			assert!(wallet.inner.db.get_settled_lightning_receive(hash).await.unwrap().is_none());
			fixture.state.lightning_delivery_unavailable.store(false, Ordering::SeqCst);
		}

		let settled = wallet.try_claim_lightning_receive(hash, false).await.unwrap();
		let receive::LightningReceiveState::Settled(receipt) = settled else {
			panic!("cooperative receive must settle");
		};
		assert_eq!(receipt.preimage, preimage);
		assert_eq!(receipt.amount, Amount::from_sat(10_000));
		let original = wallet.history_movement(mid).await.unwrap();
		assert_eq!(original.status, MovementStatus::Successful);
		assert_eq!(original.metadata["payment_preimage"], serde_json::json!(preimage));
		assert!(wallet.lightning_recovery(mid).await.unwrap().is_none());
		assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());
	}
}

#[tokio::test]
async fn lightning_receive_transient_retry_budget_survives_reopen() {
	let fixture = Fixture::new().await;
	fixture.state.lightning_claim_unavailable.store(true, Ordering::SeqCst);
	let wallet = fixture.open().await;
	let preimage = Preimage::try_from(vec![27; 32]).unwrap();
	let hash = preimage.compute_payment_hash();
	let (mid, _) = setup_receive(&fixture, &wallet, preimage, None).await;

	wallet.try_claim_lightning_receive(hash, false).await.unwrap_err();
	let checkpoint = wallet.lightning_receive_checkpoint(hash).await.unwrap().unwrap();
	assert!(matches!(checkpoint.progress, receive::Progress::PreimageRevealed(_)));
	assert_eq!(checkpoint.claim_attempts, 0, "initial claim is distinct from retries");
	assert!(!checkpoint.claim_refused);
	assert!(!wallet.lightning_recovery(mid).await.unwrap().unwrap().auto_ready);

	let budget = u32::from(wallet.config().lightning_receive_claim_retries);
	for attempt in 1..=budget {
		let wallet = fixture.open().await;
		wallet.try_claim_lightning_receive(hash, false).await.unwrap_err();
		let stored = wallet.lightning_receive_checkpoint(hash).await.unwrap().unwrap();
		assert_eq!(stored.claim_attempts, attempt);
		assert!(!stored.claim_refused);
		assert_eq!(wallet.lightning_recovery(mid).await.unwrap().unwrap().auto_ready, attempt == budget);
	}
	// No exit was accepted. A later cooperative attempt can still settle
	// without Bitcoin funding.
	fixture.state.lightning_claim_unavailable.store(false, Ordering::SeqCst);
	fixture.state.lightning_claim_accepted.store(true, Ordering::SeqCst);
	let wallet = fixture.open().await;
	let receive::LightningReceiveState::Settled(settled) =
		wallet.try_claim_lightning_receive(hash, false).await.unwrap()
	else {
		panic!("a still-unfunded recovery should allow later cooperative settlement");
	};
	assert_eq!(settled.preimage, preimage);
	assert!(wallet.lightning_recovery(mid).await.unwrap().is_none());
}

#[tokio::test]
async fn lightning_receive_at_granted_cutoff_yields_once_then_recovers_cooperatively_if_unfunded() {
	let fixture = Fixture::new().await;
	fixture.state.lightning_claim_unavailable.store(true, Ordering::SeqCst);
	let wallet = fixture.open().await;
	let preimage = Preimage::try_from(vec![31; 32]).unwrap();
	let hash = preimage.compute_payment_hash();
	let (mid, _) = setup_receive(&fixture, &wallet, preimage, None).await;
	wallet.try_claim_lightning_receive(hash, false).await.unwrap_err();
	let candidate = wallet.lightning_recovery(mid).await.unwrap().unwrap();
	assert!(!candidate.auto_ready);
	fixture.state.tip.store(candidate.safety_height.to_u32() as usize, Ordering::SeqCst);
	wallet.chain().invalidate_caches().await;
	fixture.state.lightning_claim_unavailable.store(false, Ordering::SeqCst);
	fixture.state.lightning_claim_accepted.store(true, Ordering::SeqCst);
	assert!(matches!(wallet.try_claim_lightning_receive(hash, false).await.unwrap(),
		receive::LightningReceiveState::InProgress(receive::LightningReceive {
			recovery_eligibility_observed: true, claim_attempts: 0, ..
		})));
	assert!(wallet.lightning_recovery(mid).await.unwrap().unwrap().auto_ready);
	assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());
	drop(wallet);
	let wallet = fixture.open().await;
	assert!(matches!(wallet.try_claim_lightning_receive(hash, false).await.unwrap(),
		receive::LightningReceiveState::Settled(_)));
	assert!(wallet.lightning_recovery(mid).await.unwrap().is_none());
}
