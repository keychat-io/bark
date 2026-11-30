use anyhow::Context;
use rusqlite::Transaction;

use super::Migration;

pub struct Migration0043 {}

impl Migration for Migration0043 {
	fn name(&self) -> &str {
		"Distinguish Lightning receive exit witnesses from cooperative settlement"
	}

	fn to_version(&self) -> i64 { 43 }

	fn do_migration(&self, conn: &Transaction) -> anyhow::Result<()> {
		conn.execute_batch("
			ALTER TABLE bark_settled_lightning_receive ADD COLUMN exit_witness_only
				INTEGER NOT NULL DEFAULT 0 CHECK (exit_witness_only IN (0, 1));

			INSERT INTO bark_settled_lightning_receive
				(payment_hash, preimage, invoice, amount_sat, exit_witness_only)
			SELECT json_extract(m.metadata, '$.payment_hash'),
				json_extract(m.metadata, '$.payment_preimage'), r.destination_value, r.amount, 1
			FROM bark_movements AS m
			JOIN bark_movements_received_on AS r ON m.id = r.movement_id
			WHERE m.subsystem_name = 'bark.lightning_receive' AND m.status = 'failed'
			  AND r.destination_type = 'invoice'
			  AND typeof(json_extract(m.metadata, '$.payment_hash')) = 'text'
			  AND length(json_extract(m.metadata, '$.payment_hash')) = 64
			  AND typeof(json_extract(m.metadata, '$.payment_preimage')) = 'text'
			  AND length(json_extract(m.metadata, '$.payment_preimage')) = 64
			  AND EXISTS (SELECT 1 FROM bark_movements_exited_vtxos WHERE movement_id = m.id)
			ON CONFLICT(payment_hash) DO NOTHING;

			UPDATE bark_settled_lightning_receive AS receive SET exit_witness_only = 1
			WHERE EXISTS (
				SELECT 1 FROM bark_movements AS m
				JOIN bark_movements_received_on AS r ON m.id = r.movement_id
				WHERE m.subsystem_name = 'bark.lightning_receive' AND m.status = 'failed'
				  AND r.destination_type = 'invoice' AND r.destination_value = receive.invoice
				  AND EXISTS (
					SELECT 1 FROM bark_movements_exited_vtxos AS x WHERE x.movement_id = m.id
				  )
			) AND NOT EXISTS (
				SELECT 1 FROM bark_movements AS m
				JOIN bark_movements_received_on AS r ON m.id = r.movement_id
				WHERE m.subsystem_name = 'bark.lightning_receive' AND m.status = 'successful'
				  AND r.destination_type = 'invoice' AND r.destination_value = receive.invoice
			);

			UPDATE bark_movements AS m SET metadata = json_remove(metadata, '$.payment_preimage')
			WHERE m.subsystem_name = 'bark.lightning_receive' AND m.status = 'failed'
			  AND EXISTS (SELECT 1 FROM bark_movements_exited_vtxos WHERE movement_id = m.id)
			  AND EXISTS (
				SELECT 1 FROM bark_settled_lightning_receive AS receive
				JOIN bark_movements_received_on AS r ON r.destination_value = receive.invoice
				WHERE r.movement_id = m.id AND r.destination_type = 'invoice'
				  AND receive.payment_hash = json_extract(m.metadata, '$.payment_hash')
				  AND receive.preimage = json_extract(m.metadata, '$.payment_preimage')
			  );
		").context("classify legacy Lightning receive exit witnesses")?;
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use ark::lightning::Preimage;
	use bitcoin::Amount;
	use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
	use rusqlite::Connection;

	use crate::persist::sqlite::{migrations::MigrationContext, query};

	#[test]
	fn lightning_exit_witness_migration_reopens_complete_and_interrupted_legacy_exits() {
		let path = tempfile::NamedTempFile::new().unwrap();
		let mut conn = Connection::open(path.path()).unwrap();
		let migrations = MigrationContext::new();
		migrations.init_migrations(&conn).unwrap();
		// Build the real v42 schema. The temporary trigger disappears when the
		// legacy connection closes, so reopening applies v43 and v44 normally.
		conn.execute_batch("
			CREATE TEMP TRIGGER stop_before_v43 BEFORE INSERT ON main.migrations
			WHEN NEW.value = 43 BEGIN SELECT RAISE(ABORT, 'stop at v42'); END;
		").unwrap();
		let error = migrations.do_all_migrations(&mut conn).unwrap_err();
		assert!(format!("{error:#}").contains("stop at v42"));
		assert_eq!(migrations.get_current_version(&conn).unwrap(), 42);

		let preimages: Vec<Preimage> = [31_u8, 32, 33].into_iter()
			.map(|i| Preimage::try_from(vec![i; 32]).unwrap()).collect();
		let invoices: Vec<_> = preimages.iter().map(|preimage| {
			let secp = bitcoin::secp256k1::Secp256k1::new();
			let key = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
			InvoiceBuilder::new(Currency::Regtest)
				.description("test migration receipt".into())
				.payment_hash(preimage.compute_payment_hash().to_sha256_hash())
				.payment_secret(PaymentSecret([42; 32]))
				.amount_milli_satoshis(10_000_000)
				.duration_since_epoch(std::time::Duration::from_secs(1_700_000_000))
				.min_final_cltv_expiry_delta(144)
				.build_signed(|msg| secp.sign_ecdsa_recoverable(msg, &key)).unwrap()
		}).collect();

		for (index, (preimage, invoice)) in preimages.iter().zip(&invoices).enumerate() {
			let hash = preimage.compute_payment_hash();
			let metadata = serde_json::json!({"payment_hash": hash, "payment_preimage": preimage});
			let status = if index == 2 { "successful" } else { "failed" };
			conn.execute("
				INSERT INTO bark_movements (status, subsystem_name, movement_kind, metadata,
					intended_balance, effective_balance, offchain_fee, created_at, updated_at)
				VALUES (?1, 'bark.lightning_receive', 'receive', ?2, 10000, 10000, 0,
					CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
				(status, metadata.to_string()),
			).unwrap();
			let id = conn.last_insert_rowid();
			conn.execute("
				INSERT INTO bark_movements_received_on (movement_id, destination_type, destination_value, amount)
				VALUES (?1, 'invoice', ?2, 10000)", (id, invoice.to_string()),
			).unwrap();
			if index != 2 {
				conn.execute(
					"INSERT INTO bark_movements_exited_vtxos (movement_id, vtxo_id) VALUES (?1, ?2)",
					(id, format!("{:064x}:0", index + 1)),
				).unwrap();
			}
			if index != 1 {
				// The interrupted legacy exit finished its movement before its
				// witness write. The movement still has its exact witness.
				conn.execute("
					INSERT INTO bark_settled_lightning_receive (payment_hash, preimage, invoice, amount_sat)
					VALUES (?1, ?2, ?3, 10000)", (hash.to_string(), preimage.to_string(), invoice.to_string()),
				).unwrap();
			}
		}

		drop(conn);
		let mut conn = Connection::open(path.path()).unwrap();
		migrations.do_all_migrations(&mut conn).unwrap();
		for (index, preimage) in preimages.iter().enumerate() {
			let hash = preimage.compute_payment_hash();
			assert_eq!(query::lightning_receive_exit_witness(&conn, hash).unwrap(), Some(*preimage));
			let settled = query::get_settled_lightning_receive(&conn, hash).unwrap();
			assert_eq!(settled.is_some(), index == 2);
			let metadata: String = conn.query_row("SELECT metadata FROM bark_movements WHERE id = ?1",
				[index + 1], |row| row.get(0)).unwrap();
			let metadata: serde_json::Value = serde_json::from_str(&metadata).unwrap();
			assert_eq!(metadata.get("payment_preimage").is_some(), index == 2);
		}
		let preimage = preimages[2];
		let hash = preimage.compute_payment_hash();
		query::record_settled_lightning_receive(
			&conn, hash, preimage, &invoices[2], Amount::from_sat(8_000), true,
		).unwrap();
		assert_eq!(query::get_settled_lightning_receive(&conn, hash).unwrap().unwrap().amount,
			Amount::from_sat(10_000), "an exit witness cannot downgrade a genuine cooperative receipt");
	}
}
