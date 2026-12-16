use super::*;
use crate::actions::board_legacy::{BoardLegacy as Board, BoardRecovery, BoardRegistrationFailure, Progress, board_action_id};
use ark::test_util::dummy::DummyTestVtxoSpec;
use bitcoin::{Network, Txid};
use serde_json::json;

#[tokio::test]
async fn first_board_cpfp_rechecks_reorg_and_preserves_an_exit_already_seen_on_chain() {
	let fixture = Fixture::new().await;
	let wallet = fixture.open_with_board_policy(true).await;
	let (tx, proof) = DummyTestVtxoSpec {
		server_keypair: fixture.state.server,
		..Default::default()
	}
	.build();
	let funding = proof.chain_anchor();
	let exit_txid = proof.point().txid;
	let id = proof.id();
	let movement_id = MovementId(1);
	wallet
		.inner
		.db
		.store_vtxos(&[(
			&proof,
			&VtxoState::Locked {
				holder: Some(movement_id.into()),
			},
		)])
		.await
		.unwrap();
	wallet
		.store_board_checkpoint(&Board {
			id: board_action_id(funding),
			funding_tx: Some(tx),
			funding_psbt: None,
			vtxo_id: id,
			amount: proof.amount(),
			movement_id,
			required_confirmations: Some(2),
			progress: Progress::Confirming { last_park_error: None },
			recovery: BoardRecovery::ExitSelected {
				failure: BoardRegistrationFailure::ServerUnavailable,
			},
		})
		.await
		.unwrap();

	let observations = &fixture.state.chain_txs;
	let hash = bitcoin::blockdata::constants::genesis_block(Network::Regtest).block_hash();
	let tip = fixture.state.tip.load(Ordering::SeqCst);
	let set_status = |txid: Txid, status| {
		let info = json!({"txid": txid, "version": 2, "locktime": 0, "vin": [], "vout": [],
			"size": 0, "weight": 0, "fee": 0, "status": status});
		observations
			.lock()
			.insert(format!("/tx/{txid}"), serde_json::to_vec(&info).unwrap());
	};
	let outspend = format!("/tx/{}/outspend/{}", funding.txid, funding.vout);
	observations
		.lock()
		.insert(outspend.clone(), br#"{"spent":false}"#.to_vec());
	set_status(
		funding.txid,
		json!({"confirmed": true, "block_height": tip, "block_hash": hash}),
	);
	assert!(!wallet.board_allows_first_exit_cpfp(id, exit_txid).await.unwrap());
	set_status(
		funding.txid,
		json!({"confirmed": true, "block_height": tip - 1, "block_hash": hash}),
	);
	assert!(wallet.board_allows_first_exit_cpfp(id, exit_txid).await.unwrap());
	observations.lock().insert(outspend, br#"{"spent":true}"#.to_vec());
	assert!(!wallet.board_allows_first_exit_cpfp(id, exit_txid).await.unwrap());
	set_status(funding.txid, json!({"confirmed": false}));
	assert!(!wallet.board_allows_first_exit_cpfp(id, exit_txid).await.unwrap());
	set_status(exit_txid, json!({"confirmed": false}));
	assert!(wallet.board_allows_first_exit_cpfp(id, exit_txid).await.unwrap());
}
