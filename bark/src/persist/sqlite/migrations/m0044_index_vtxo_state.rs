//! Index the VTXO state history by VTXO.
//!
//! Keychat already uses version 43 for Lightning receive exit witnesses.
//! The upstream Bark 0.9.0 migration 43 therefore runs as version 44.
//!
//! The `vtxo_id` column of `most_recent_vtxo_state` must come from the
//! grouped CTE. SQLite then pushes a `vtxo_id` filter into the `GROUP BY` and
//! seeks the index. Otherwise a lookup of one VTXO reads the full history.

use anyhow::Context;
use rusqlite::Transaction;

use super::Migration;

pub struct Migration0044 {}

impl Migration for Migration0044 {
	fn name(&self) -> &str {
		"Index the VTXO state history by VTXO"
	}

	fn to_version(&self) -> i64 { 44 }

	fn do_migration(&self, conn: &Transaction) -> anyhow::Result<()> {
		conn.execute_batch("
			CREATE INDEX vtxo_state_vtxo_id_idx
			ON bark_vtxo_state (vtxo_id, id);

			DROP VIEW most_recent_vtxo_state;
			CREATE VIEW most_recent_vtxo_state
				(id, last_updated_at, vtxo_id, state_kind, state)
			AS
			WITH most_recent AS (
				SELECT vtxo_id, MAX(id) as id FROM bark_vtxo_state GROUP BY vtxo_id
			)
			SELECT
				most_recent.id,
				vs.created_at,
				most_recent.vtxo_id,
				vs.state_kind,
				vs.state
			FROM most_recent JOIN bark_vtxo_state as vs
				ON vs.id = most_recent.id;
		").context("failed to index bark_vtxo_state")?;

		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use std::path::Path;

	use rusqlite::Connection;

	use crate::persist::sqlite::{SqliteClient, SqliteEncryptionKey, apply_sqlcipher_key};

	use super::super::MigrationContext;

	const KEY: &str = "raw:1111111111111111111111111111111111111111111111111111111111111111";

	fn open_without_migration(path: &Path) -> Connection {
		let conn = Connection::open(path).unwrap();
		let key = SqliteEncryptionKey::parse(KEY).unwrap();
		apply_sqlcipher_key(&conn, Some(&key)).unwrap();
		conn
	}

	fn state_view_sql(conn: &Connection) -> String {
		conn.query_row(
			"SELECT sql FROM sqlite_schema WHERE name = 'most_recent_vtxo_state'",
			[], |row| row.get(0),
		).unwrap()
	}

	fn assert_retained_rows(conn: &Connection) {
		let vtxo: (i64, String, bool) = conn.query_row(
			"SELECT amount_sat, state_kind, registered FROM vtxo_view WHERE id = 'first'",
			[], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
		).unwrap();
		assert_eq!(vtxo, (20_000, "Locked".into(), true));
		let state_count: i64 = conn.query_row(
			"SELECT COUNT(*) FROM bark_vtxo_state", [], |row| row.get(0),
		).unwrap();
		assert_eq!(state_count, 3);
		let witness_only: bool = conn.query_row(
			"SELECT exit_witness_only FROM bark_settled_lightning_receive WHERE payment_hash = 'hash'",
			[], |row| row.get(0),
		).unwrap();
		assert!(witness_only);
	}

	#[test]
	fn vtxo_state_index_v44_rolls_back_and_reopens_encrypted_v43() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("bark.sqlite");
		let migrations = MigrationContext::new();
		let mut conn = open_without_migration(&path);
		migrations.init_migrations(&conn).unwrap();
		// Stop at v43 and inject a fault after both v44 schema changes.
		conn.execute_batch("
			CREATE TRIGGER reject_v44 BEFORE INSERT ON migrations WHEN NEW.value = 44
			BEGIN SELECT RAISE(ABORT, 'injected migration version write failure'); END;
		").unwrap();
		migrations.do_all_migrations(&mut conn).unwrap_err();
		assert_eq!(migrations.get_current_version(&conn).unwrap(), 43);
		let original_view = state_view_sql(&conn);
		conn.execute_batch("
			INSERT INTO bark_vtxo (id, amount_sat, registered)
			VALUES ('first', 20000, 1), ('second', 30000, 0);
			INSERT INTO bark_vtxo_state (vtxo_id, state_kind, state)
			VALUES ('first', 'Spendable', x'01'), ('second', 'Spendable', x'02'), ('first', 'Locked', x'03');
			INSERT INTO bark_settled_lightning_receive
				(payment_hash, preimage, invoice, amount_sat, exit_witness_only)
			VALUES ('hash', 'preimage', 'invoice', 10000, 1);
		").unwrap();
		drop(conn);

		let error = SqliteClient::open_with_key(&path, KEY).unwrap_err();
		assert!(format!("{error:#}").contains("injected migration version write failure"));
		let conn = open_without_migration(&path);
		assert_eq!(migrations.get_current_version(&conn).unwrap(), 43);
		assert_eq!(state_view_sql(&conn), original_view);
		let has_index: bool = conn.query_row(
			"SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = 'vtxo_state_vtxo_id_idx')",
			[], |row| row.get(0),
		).unwrap();
		assert!(!has_index);
		assert_retained_rows(&conn);
		conn.execute("DROP TRIGGER reject_v44", []).unwrap();
		conn.execute_batch("
			CREATE TRIGGER reject_v45 BEFORE INSERT ON migrations WHEN NEW.value = 45
			BEGIN SELECT RAISE(ABORT, 'stop once the Keychat 0.9.0 schema is committed'); END;
		").unwrap();
		drop(conn);

		let error = SqliteClient::open_with_key(&path, KEY).unwrap_err();
		assert!(format!("{error:#}").contains("stop once the Keychat 0.9.0 schema is committed"));
		let conn = open_without_migration(&path);
		assert_eq!(migrations.get_current_version(&conn).unwrap(), 44);
		assert_retained_rows(&conn);
		conn.execute("DROP TRIGGER reject_v45", []).unwrap();
		drop(conn);

		for _ in 0..2 {
			let client = SqliteClient::open_with_key(&path, KEY).unwrap();
			let conn = client.connect().unwrap();
			assert_eq!(migrations.get_current_version(&conn).unwrap(), 45);
			conn.prepare("SELECT action_id FROM bark_board").unwrap();
			assert_retained_rows(&conn);
			let mut statement = conn.prepare(
				"EXPLAIN QUERY PLAN SELECT * FROM most_recent_vtxo_state WHERE vtxo_id = ?1",
			).unwrap();
			let plan = statement.query_map(["first"], |row| row.get::<_, String>(3)).unwrap()
				.collect::<rusqlite::Result<Vec<_>>>().unwrap();
			assert!(plan.iter().any(|step| step.contains("vtxo_state_vtxo_id_idx (vtxo_id=?)")),
				"expected a targeted VTXO state lookup, got {plan:?}");
		}
	}
}
