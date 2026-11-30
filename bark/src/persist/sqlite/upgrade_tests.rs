//! Frozen by the patched 0.7 producer before the vendor upgrade. Never regenerated
//! by these tests; see tests/fixtures/bark-0.7.0/README.md for provenance.
use super::*;
use crate::persist::models::{RoundStateId, SerdeRoundState};
use crate::round::RoundState;
use crate::vtxo::VtxoStateKind;

const KEY: &str = "pw:disposable-bark-070-upgrade";

#[tokio::test]
async fn upgrade_070_encrypted_store_preserves_rounds_and_payment_terms() {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("wallet.sqlite");
	std::fs::write(&path, include_bytes!("../../../tests/fixtures/bark-0.7.0/wallet.sqlite")).unwrap();
	assert!(SqliteClient::open_with_key(&path, "pw:wrong-upgrade-key").is_err());
	for _ in 0..2 {
		let db = SqliteClient::open_with_key(&path, KEY).unwrap();
		let properties = db.read_properties().await.unwrap().unwrap();
		assert_eq!(properties.network, bitcoin::Network::Regtest);
		assert_eq!(properties.fingerprint, crate::WalletSeed::new_from_seed(bitcoin::Network::Regtest, &[7;64]).fingerprint());
		assert_eq!(db.get_mailbox_checkpoint().await.unwrap(), 42);
		assert_eq!(db.get_vtxos_by_state(&[VtxoStateKind::Spendable]).await.unwrap().len(), 1);
		let ids = db.get_pending_round_state_ids().await.unwrap();
		assert_eq!(ids.len(), 3);
		for (index, blob) in [
			include_bytes!("../../../tests/fixtures/bark-0.7.0/waiting.msgpack").as_slice(),
			include_bytes!("../../../tests/fixtures/bark-0.7.0/submitted.msgpack").as_slice(),
			include_bytes!("../../../tests/fixtures/bark-0.7.0/possible-forfeit.msgpack").as_slice(),
		].into_iter().enumerate() {
			let frozen: SerdeRoundState = rmp_serde::from_slice(blob).unwrap();
			let frozen = RoundState::from(frozen);
			let loaded = db.get_round_state_by_id(RoundStateId(index as u32 + 1)).await.unwrap().unwrap();
			assert_eq!(loaded.state().participation.inputs[0].id(), frozen.participation.inputs[0].id());
			assert_eq!(loaded.state().is_scheduled_waiting(), index == 0);
			assert_eq!(loaded.state().sent_forfeit_sigs, index == 2);
			assert_eq!(loaded.state().scheduled_height(), Some(100.into()));
			assert_eq!(loaded.state().movement_id(), Some(crate::movement::MovementId::new(1)));
		}
		let actions = db.get_all_wallet_action_checkpoints().await.unwrap();
		assert_eq!(actions.len(), 2);
		for raw in [include_str!("../../../tests/fixtures/bark-0.7.0/lightning.json"), include_str!("../../../tests/fixtures/bark-0.7.0/bitcoin-send.json")] {
			let frozen: crate::actions::WalletActionCheckpoint = serde_json::from_str(raw).unwrap();
			assert!(actions.contains(&frozen));
		}
		let send = actions.iter().find_map(|a| a.as_lightning_send()).unwrap();
		assert_eq!(send.payment_amount.to_sat(), 1000);
		assert_eq!(send.fee.to_sat(), 10);
		assert_eq!(send.retry_for, None);
		let offboard = actions.iter().find_map(|a| a.as_offboard()).unwrap();
		assert_eq!(offboard.onchain_output_amount.to_sat(), 10_000);
		assert_eq!(offboard.committed_fee.to_sat(), 1_200);
	}
}
