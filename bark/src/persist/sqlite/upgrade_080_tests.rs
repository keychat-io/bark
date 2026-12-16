//! Reads a frozen SQLCipher wallet written by the Keychat Bark 0.8.0 build.
//! See tests/fixtures/bark-0.8.0/README.md for the original capture.

use std::sync::Arc;

use ark::vtxo::VtxoId;
use bdk_wallet::KeychainKind;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::{Amount, FeeRate, Network, OutPoint, TxOut, Txid};
use serde::{Deserialize, Serialize};

use super::SqliteClient;
use crate::actions::board_legacy as board;
use crate::actions::offboard::Offboard;
use crate::actions::{WalletActionCheckpoint, WalletActionId};
use crate::lock_manager::memory::MemoryLockManager;
use crate::movement::{Movement, MovementId, PaymentMethod};
use crate::onchain::{OnchainWallet, OnchainWalletTrait};
use crate::persist::BarkPersister;
use crate::vtxo::{VtxoState, VtxoStateKind};
use crate::{Config, OpenWalletArgs, Wallet, WalletProperties, WalletSeed};

const SEED: [u8; 64] = [19; 64];
const NETWORK: Network = Network::Regtest;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Snapshot {
	properties: WalletProperties,
	mailbox_checkpoint: u64,
	offchain: OffchainBalances,
	vtxos: Vec<(VtxoId, u64, VtxoState, PublicKey)>,
	movements: Vec<Movement>,
	offboard: Offboard,
	board_id: WalletActionId,
	board_vtxo_id: VtxoId,
	board_movement_id: MovementId,
	board_confirmations: Option<u32>,
	board_funding_psbt: String,
	onchain_confirmed_sat: u64,
	onchain_spendable_sat: u64,
	onchain_utxos: Vec<(OutPoint, TxOut, bool)>,
	onchain_history: Vec<Txid>,
	onchain_receive_address: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OffchainBalances {
	spendable: u64,
	needs_refresh: u64,
	pending_lightning_send: u64,
	claimable_lightning_receive: u64,
	pending_in_round: u64,
	pending_exit: u64,
	pending_board: u64,
	pending_arkoor_send: u64,
	pending_offboard: u64,
	total: u64,
}

fn fixture_key() -> String {
	format!("raw:{}", "a3".repeat(32))
}

async fn open_wallet(db: Arc<SqliteClient>, seed: &[u8; 64]) -> anyhow::Result<Wallet> {
	let mut config = Config::network_default(NETWORK);
	config.server_address = "http://127.0.0.1:1".into();
	config.esplora_address = Some("http://127.0.0.1:1".into());
	Wallet::open(
		NETWORK,
		WalletSeed::new_from_seed(NETWORK, seed),
		config,
		OpenWalletArgs {
			create_if_not_exists: false,
			run_daemon: false,
			persister: Some(db),
			chain_source: Some(Arc::new(crate::chain::ChainSource::offline_for_test(
				NETWORK,
			))),
			lock_manager: Some(Box::new(MemoryLockManager::new())),
			..Default::default()
		},
	)
	.await
}

async fn capture(db: &SqliteClient, wallet: &Wallet, onchain: &OnchainWallet) -> Snapshot {
	let properties = db.read_properties().await.unwrap().unwrap();
	assert_eq!(wallet.fingerprint(), properties.fingerprint);
	let (balance, tip, _) = wallet.local_balance().await.unwrap();
	assert_eq!(tip, None, "this fixture is opened offline");
	let offchain = OffchainBalances {
		spendable: balance.spendable.to_sat(),
		needs_refresh: balance.needs_refresh.to_sat(),
		pending_lightning_send: balance.pending_lightning_send.to_sat(),
		claimable_lightning_receive: balance.claimable_lightning_receive.to_sat(),
		pending_in_round: balance.pending_in_round.to_sat(),
		pending_exit: balance.pending_exit.to_sat(),
		pending_board: balance.pending_board.to_sat(),
		pending_arkoor_send: balance.pending_arkoor_send.to_sat(),
		pending_offboard: balance.pending_offboard.to_sat(),
		total: balance.total().to_sat(),
	};

	let mut vtxos = Vec::new();
	for vtxo in db.get_vtxos_by_state(VtxoStateKind::ALL).await.unwrap() {
		let keypair = wallet.get_vtxo_key(&vtxo.vtxo).await.unwrap();
		assert_eq!(Some(keypair.public_key()), vtxo.user_pubkey());
		vtxos.push((
			vtxo.id(),
			vtxo.amount().to_sat(),
			vtxo.state,
			keypair.public_key(),
		));
	}
	vtxos.sort_by_key(|row| row.0);

	let mut movements = wallet.history().await.unwrap();
	movements.sort_by_key(|movement| movement.id);
	let actions = db.get_all_wallet_action_checkpoints().await.unwrap();
	assert_eq!(actions.len(), 2);
	let offboard = actions
		.iter()
		.find_map(WalletActionCheckpoint::as_offboard)
		.unwrap();
	let board = actions
		.iter()
		.find_map(WalletActionCheckpoint::as_board_legacy)
		.unwrap();
	assert!(matches!(board.progress, board::Progress::Confirming { .. }));
	let funding = board.to_broadcast().unwrap().unwrap();
	let board_vtxo = wallet.get_full_vtxo(board.vtxo_id).await.unwrap();
	assert_eq!(board_vtxo.amount(), board.amount);
	ark::board::legacy::BoardBuilder::new_from_vtxo(
		&board_vtxo,
		&funding,
		properties.server_pubkey.unwrap(),
	)
	.unwrap();
	assert_eq!(
		*onchain.get_tx(funding.compute_txid()).unwrap().tx_node.tx,
		funding
	);

	let destination = PaymentMethod::Bitcoin(
		offboard
			.check_destination(NETWORK)
			.unwrap()
			.into_unchecked(),
	);
	let offboard_movement = db
		.get_movement_id_by_action(&offboard.id)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(
		db.get_movements_by_payment_method(&destination)
			.await
			.unwrap(),
		[wallet.history_movement(offboard_movement).await.unwrap()],
	);
	assert_eq!(
		db.get_movement_id_by_action(&board.id).await.unwrap(),
		Some(board.movement_id)
	);

	let mut onchain_utxos = onchain
		.list_unspent()
		.into_iter()
		.map(|utxo| {
			assert!(utxo.chain_position.is_confirmed());
			(
				utxo.outpoint,
				utxo.txout,
				onchain.is_outpoint_locked(utxo.outpoint),
			)
		})
		.collect::<Vec<_>>();
	onchain_utxos.sort_by_key(|row| row.0);
	let mut onchain_history = onchain
		.list_transactions()
		.iter()
		.map(|tx| tx.compute_txid())
		.collect::<Vec<_>>();
	onchain_history.sort_unstable();
	Snapshot {
		properties,
		mailbox_checkpoint: db.get_mailbox_checkpoint().await.unwrap(),
		offchain,
		vtxos,
		movements,
		offboard: offboard.clone(),
		board_id: board.id.clone(),
		board_vtxo_id: board.vtxo_id,
		board_movement_id: board.movement_id,
		board_confirmations: board.required_confirmations,
		board_funding_psbt: board.funding_psbt.as_ref().unwrap().serialize_hex(),
		onchain_confirmed_sat: onchain.balance().confirmed.to_sat(),
		onchain_spendable_sat: onchain.spendable_confirmed_balance().to_sat(),
		onchain_utxos,
		onchain_history,
		onchain_receive_address: onchain
			.peek_address(KeychainKind::External, 0)
			.address
			.to_string(),
	}
}

async fn verify_onchain_signing(onchain: &mut OnchainWallet, snapshot: &Snapshot) {
	let (expected_outpoint, prevout, _) = snapshot
		.onchain_utxos
		.iter()
		.find(|(_, _, locked)| !locked)
		.unwrap();
	let recipient = snapshot.offboard.check_destination(NETWORK).unwrap();
	let proposal = onchain
		.prepare_tx_confirmed(
			&[(recipient, Amount::from_sat(12_000))],
			FeeRate::BROADCAST_MIN,
		)
		.await
		.unwrap();
	let tx = onchain
		.sign_psbt(proposal)
		.await
		.unwrap()
		.extract_tx()
		.unwrap();
	assert_eq!(tx.input.len(), 1);
	assert_eq!(tx.input[0].previous_output, *expected_outpoint);
	assert_eq!(tx.input[0].witness.len(), 1);
	let signature =
		bitcoin::taproot::Signature::from_slice(tx.input[0].witness.nth(0).unwrap()).unwrap();
	let digest = SighashCache::new(&tx)
		.taproot_key_spend_signature_hash(0, &Prevouts::All(&[prevout]), signature.sighash_type)
		.unwrap();
	assert!(prevout.script_pubkey.is_p2tr());
	let pubkey = XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..]).unwrap();
	Secp256k1::verification_only()
		.verify_schnorr(
			&signature.signature,
			&Message::from_digest(digest.to_byte_array()),
			&pubkey,
		)
		.unwrap();
}

#[tokio::test]
async fn upgrade_080_encrypted_funded_wallet_preserves_balances_and_signers() {
	let frozen = include_bytes!("../../../tests/fixtures/bark-0.8.0/wallet.sqlite");
	let expected: Snapshot = serde_json::from_str(include_str!(
		"../../../tests/fixtures/bark-0.8.0/baseline.json"
	))
	.unwrap();
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("wallet.sqlite");
	std::fs::write(&path, frozen).unwrap();
	assert!(SqliteClient::open_with_key(&path, "pw:incorrect-key").is_err());
	assert!(std::fs::read(&path).unwrap() == frozen.as_slice());

	for reopening in 0..2 {
		let db = Arc::new(SqliteClient::open_with_key(&path, fixture_key()).unwrap());
		let applied: bool = db
			.connect()
			.unwrap()
			.query_row(
				"SELECT EXISTS (SELECT 1 FROM migrations WHERE value = 44)",
				[],
				|row| row.get(0),
			)
			.unwrap();
		assert!(applied, "the funded wallet must reach migration 44");
		assert!(open_wallet(db.clone(), &[20; 64]).await.is_err());
		let wallet = open_wallet(db.clone(), &SEED).await.unwrap();
		let mut onchain = OnchainWallet::load_or_create(NETWORK, SEED, db.clone())
			.await
			.unwrap();
		assert_eq!(capture(&db, &wallet, &onchain).await, expected);

		if reopening == 1 {
			verify_onchain_signing(&mut onchain, &expected).await;
			assert_eq!(capture(&db, &wallet, &onchain).await, expected);
		}
	}
}
