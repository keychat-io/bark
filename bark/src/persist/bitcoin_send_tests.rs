use super::*;
use crate::actions::offboard::{Offboard, OffboardKind, Progress as OffboardProgress};

fn checkpoint() -> WalletActionCheckpoint {
	Offboard {
		recovery_automatic: false,
		id: "keychat-btc-11111111-1111-4111-8111-111111111111".into(),
		initiated_at: Some(jiff::Timestamp::now()),
		destination: bitcoin::Address::from_str("1BoatSLRHtKNngkdXEeobR76b53LETtpyT").unwrap(),
		onchain_output_amount: Amount::from_sat(10_000),
		committed_fee: Amount::from_sat(1_200),
		committed_fee_rate: bitcoin::FeeRate::BROADCAST_MIN,
		kind: OffboardKind::SendOnchain {
			input_vtxo_ids: vec![VtxoId::from_slice(&[1; 36]).unwrap()],
			arkoor_key_index: 2, change_key_index: 3,
			change_pieces: Some(vec![Amount::from_sat(8_800)]),
		},
		progress: OffboardProgress::Start,
	}.into()
}

pub(crate) async fn run<A: BarkPersister, B: BarkPersister>(a: &A, b: &B) {
	let confirmed = checkpoint();
	let id = confirmed.id();
	a.upsert_wallet_action_checkpoint(&id, &confirmed).await.unwrap();
	b.upsert_wallet_action_checkpoint(&id, &confirmed).await.unwrap();
	// The persisted pre-network checkpoint retains exact recipient, total fee,
	// selected inputs, change keys/pieces, operation identity and creation time.
	assert_eq!(a.get_wallet_action_checkpoint(&id).await.unwrap(), Some(confirmed.clone()));
	assert_eq!(b.get_wallet_action_checkpoint(&id).await.unwrap(), Some(confirmed.clone()));
	assert!(a.get_all_wallet_action_checkpoints().await.unwrap().contains(&confirmed));
	a.remove_wallet_action_checkpoint(&id).await.unwrap();
	b.remove_wallet_action_checkpoint(&id).await.unwrap();
}

#[test]
fn legacy_offboard_checkpoint_without_timestamp_still_loads() {
	let mut json = serde_json::to_value(checkpoint()).unwrap();
	assert!(json["Offboard"].as_object_mut().unwrap().remove("initiated_at").is_some());
	let recovered: WalletActionCheckpoint = serde_json::from_value(json).unwrap();
	let recovered = recovered.into_offboard().unwrap();
	assert_eq!(recovered.initiated_at, None);
	assert_eq!(recovered.onchain_output_amount.to_sat(), 10_000);
	assert_eq!(recovered.committed_fee.to_sat(), 1_200);
}
