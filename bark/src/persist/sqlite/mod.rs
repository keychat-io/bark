//! SQLite persistence backend for Bark.
//!
//! This module provides a concrete implementation of the `BarkPersister` trait
//! backed by a local SQLite database. It encapsulates schema creation and
//! migrations, typed query helpers, and conversions between in-memory models
//! and their stored representations. Operations are performed using explicit
//! connections and transactions to ensure atomic updates across related tables,
//! covering wallet properties, movements, vtxos and their states, round
//! lifecycle data, Lightning receives, exit tracking, and sync metadata.

mod convert;
mod migrations;
mod query;
mod timestamp;


use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{bail, Context};
use bitcoin::{Amount, Network, Txid};
use bitcoin::bip32::Fingerprint;
use bitcoin::secp256k1::PublicKey;
use lightning_invoice::Bolt11Invoice;
use log::debug;
use rusqlite::{Connection, OpenFlags, OptionalExtension};

use ark::{Vtxo, VtxoId};
use ark::lightning::{PaymentHash, Preimage};
use ark::vtxo::Full;

use crate::WalletProperties;
use crate::actions::{WalletActionCheckpoint, WalletActionId};
use crate::exit::{ExitStateKind, ExitTxOrigin};
use crate::movement::{Movement, MovementId, MovementStatus, MovementSubsystem, PaymentMethod};
use crate::movement::update::MovementUpdate;
use crate::persist::{BarkPersister, RoundStateId, StoredRoundState, Unlocked};
use crate::persist::models::{PaidInvoice, SettledLightningReceive, StoredBoard, StoredExit};
use crate::round::RoundState;
use crate::vtxo::{VtxoLockHolder, VtxoState, VtxoStateKind, WalletVtxo};


/// The default sqlite db file for when no file path was provided
pub const DEFAULT_DB_FILE: &str = "db.sqlite";

/// An implementation of the BarkPersister using rusqlite. Changes are persisted using the given
/// [PathBuf].
#[derive(Debug, Clone)]
pub struct SqliteClient {
	connection_string: PathBuf,
	key: Option<SqliteEncryptionKey>,
}

#[derive(Debug, Clone)]
enum SqliteEncryptionKey {
	Raw(String),
	Passphrase(String),
}

impl SqliteClient {
	/// Open a new in-memory [SqliteClient].
	///
	/// Keychat disables unkeyed disk storage for Bark. Use
	/// [`SqliteClient::open_with_key`] for persistent databases.
	pub fn open(db_file: impl AsRef<Path>) -> anyhow::Result<SqliteClient> {
		Self::open_inner(db_file, None)
	}

	/// Open a new SQLCipher-backed [SqliteClient] with the given file path and key.
	///
	/// The key format matches Keychat's Cashu storage layer:
	/// - `raw:<64-hex>` passes a 32-byte raw SQLCipher key.
	/// - `pw:<passphrase>` passes a SQLCipher passphrase.
	pub fn open_with_key(
		db_file: impl AsRef<Path>,
		key: impl AsRef<str>,
	) -> anyhow::Result<SqliteClient> {
		Self::open_inner(db_file, Some(SqliteEncryptionKey::parse(key.as_ref())?))
	}

	/// Check a revealed public key in an existing wallet without opening or
	/// migrating the wallet, or loading its seed.
	pub fn has_revealed_vtxo_key(
		db_file: impl AsRef<Path>,
		db_key: &str,
		public_key: &PublicKey,
	) -> anyhow::Result<bool> {
		let conn = Self::open_read_only(db_file.as_ref(), Some(db_key))?;
		Ok(query::get_public_key_idx(&conn, public_key)?.is_some())
	}

	fn open_read_only(path: &Path, db_key: Option<&str>) -> anyhow::Result<Connection> {
		let conn = Connection::open_with_flags(
			path,
			OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
		).with_context(|| format!("failed to open {} read-only", path.display()))?;
		let Some(db_key) = db_key else { return Ok(conn) };
		// Read-only inspection must not checkpoint or apply persistent settings.
		conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
			.context("storage error: configure checkpoint on close")?;
		conn.execute_batch("PRAGMA cipher_memory_security = ON;")
			.context("storage error: Failed to set cipher memory security")?;
		let key = SqliteEncryptionKey::parse(db_key)?;
		key.apply(&conn).map_err(|e| match key {
			SqliteEncryptionKey::Raw(_) => anyhow::anyhow!("storage error: Failed to set raw encryption key: {e}"),
			SqliteEncryptionKey::Passphrase(_) => anyhow::anyhow!("storage error: Failed to set passphrase encryption key: {e}"),
		})?;
		// Compatibility configures the codec created by PRAGMA key.
		conn.execute_batch(
			"PRAGMA cipher_compatibility = 4; \
			 PRAGMA secure_delete = ON; \
			 PRAGMA cipher_page_size = 4096;",
		).context("storage error: Failed to set cipher pragmas")?;
		Ok(conn)
	}

	fn open_inner(
		db_file: impl AsRef<Path>,
		key: Option<SqliteEncryptionKey>,
	) -> anyhow::Result<SqliteClient> {
		let path = db_file.as_ref().to_path_buf();
		if key.is_none() && !is_memory_connection_path(&path) {
			bail!(
				"Bark SQLite disk storage requires a SQLCipher key; use SqliteClient::open_with_key",
			);
		}

		debug!("Opening database at {}", path.display());
		let mut conn = rusqlite::Connection::open(&path)
			.with_context(|| format!("Error connecting to database {}", path.display()))?;
		apply_sqlcipher_key(&conn, key.as_ref())
			.with_context(|| format!("Error unlocking database {}", path.display()))?;

		// The db holds wallet state. New wallets are hardened at creation; for
		// older or externally-created dbs we only warn rather than chmod on
		// every open, which would override a deliberate setup.
		crate::fs_perms::warn_if_loose(&path, 0o600);

		let migrations = migrations::MigrationContext::new();
		migrations.do_all_migrations(&mut conn)?;

		Ok(Self { connection_string: path, key })
	}

	/// The network and seed fingerprint of the wallet in the database at
	/// `db_file`, or `None` when it holds no initialized wallet.
	///
	/// Reads without side effects: the file is opened read-only and no
	/// migration runs. A database without wallet properties, as a crash
	/// during wallet creation leaves it, is `None`. A file that cannot be
	/// opened or read as a bark database is an error, so a corrupt wallet is
	/// never mistaken for an absent one.
	pub fn read_wallet_identity(
		db_file: impl AsRef<Path>,
	) -> anyhow::Result<Option<(Network, Fingerprint)>> {
		Self::read_wallet_identity_inner(db_file.as_ref(), None)
	}

	/// Read an encrypted wallet's network and fingerprint without opening it for writes.
	pub fn read_wallet_identity_with_key(
		db_file: impl AsRef<Path>, key: &str,
	) -> anyhow::Result<Option<(Network, Fingerprint)>> {
		Self::read_wallet_identity_inner(db_file.as_ref(), Some(key))
	}

	fn read_wallet_identity_inner(
		path: &Path, key: Option<&str>,
	) -> anyhow::Result<Option<(Network, Fingerprint)>> {
		let conn = Self::open_read_only(path, key)?;

		// Wallet creation writes the schema before the properties row.
		let has_table: i64 = conn.query_row(
			"SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'bark_properties'",
			[],
			|row| row.get(0),
		).context("failed to inspect database schema")?;
		if has_table == 0 {
			return Ok(None);
		}

		let row = conn.query_row(
			"SELECT network, fingerprint FROM bark_properties LIMIT 1",
			[],
			|row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
		).optional().context("failed to read wallet properties")?;
		let Some((network, fingerprint)) = row else {
			return Ok(None);
		};

		let network = Network::from_str(&network)
			.with_context(|| format!("wallet properties hold an unknown network {:?}", network))?;
		let fingerprint = Fingerprint::from_str(&fingerprint)
			.with_context(|| format!("wallet properties hold an invalid fingerprint {:?}", fingerprint))?;
		Ok(Some((network, fingerprint)))
	}

	fn connect(&self) -> anyhow::Result<Connection> {
		let conn = rusqlite::Connection::open(&self.connection_string)
			.with_context(|| format!("Error connecting to database {}", self.connection_string.display()))?;
		apply_sqlcipher_key(&conn, self.key.as_ref())
			.with_context(|| format!("Error unlocking database {}", self.connection_string.display()))?;
		Ok(conn)
	}
}

impl SqliteEncryptionKey {
	fn parse(input: &str) -> anyhow::Result<Self> {
		if let Some(hex) = input.strip_prefix("raw:") {
			if hex.len() != 64 {
				bail!("storage error: raw: key must be exactly 64 hex chars (32 bytes); got {}", hex.len());
			}
			if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
				bail!("storage error: raw: key must contain only hex chars [0-9a-fA-F]");
			}
			Ok(Self::Raw(hex.to_owned()))
		} else if let Some(passphrase) = input.strip_prefix("pw:") {
			if passphrase.is_empty() {
				bail!("storage error: pw: key cannot be empty");
			}
			Ok(Self::Passphrase(passphrase.to_owned()))
		} else {
			bail!(
				"storage error: SQLCipher key must be prefixed with 'raw:' (64 hex) or \
				 'pw:<passphrase>'; got bare string of length {}",
				input.len(),
			);
		}
	}

	fn apply(&self, conn: &Connection) -> rusqlite::Result<()> {
		match self {
			Self::Raw(hex) => {
				// SQLCipher requires a literal x'…' for raw keys. parse validates the hex.
				let pragma = format!("PRAGMA key = \"x'{}'\";", hex);
				conn.execute_batch(&pragma)
			},
			Self::Passphrase(passphrase) => conn.pragma_update(None, "key", passphrase),
		}
	}
}

fn is_memory_connection_path(path: &Path) -> bool {
	let connection = path.to_string_lossy();
	connection == ":memory:"
		|| (connection.starts_with("file:") && connection.contains("mode=memory"))
}

fn apply_sqlcipher_key(
	conn: &Connection,
	key: Option<&SqliteEncryptionKey>,
) -> anyhow::Result<()> {
	let Some(key) = key else {
		return Ok(());
	};

	conn.execute_batch(
		"PRAGMA cipher_compatibility = 4; \
		 PRAGMA cipher_memory_security = ON;",
	)?;

	key.apply(conn)?;

	conn.execute_batch(
		"PRAGMA auto_vacuum = INCREMENTAL; \
		 PRAGMA secure_delete = ON; \
		 PRAGMA cipher_page_size = 4096;",
	)?;

	Ok(())
}

#[async_trait]
impl BarkPersister for SqliteClient {
	async fn maintenance_instance_id(&self) -> anyhow::Result<String> {
		let mut conn = self.connect()?;
		let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
		tx.execute_batch("CREATE TABLE IF NOT EXISTS keychat_maintenance_identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), instance_id TEXT NOT NULL); INSERT OR IGNORE INTO keychat_maintenance_identity VALUES (1,lower(hex(randomblob(16))));")?;
		let id = tx.query_row("SELECT instance_id FROM keychat_maintenance_identity WHERE singleton=1", [], |row| row.get(0))?;
		tx.commit()?;
		Ok(id)
	}

	async fn existing_maintenance_instance_id(&self) -> anyhow::Result<Option<String>> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		let exists: bool = tx.query_row(
			"SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='keychat_maintenance_identity')",
			[], |row| row.get(0),
		)?;
		if !exists {
			return Ok(None);
		}
		Ok(tx.query_row(
			"SELECT instance_id FROM keychat_maintenance_identity WHERE singleton=1",
			[], |row| row.get(0),
		).optional()?)
	}

	async fn round_spend_snapshot(&self) -> anyhow::Result<crate::round::RoundSpendSnapshot> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		let vtxos = query::get_all_vtxos(&tx)?;
		let rounds = query::get_pending_round_state_ids(&tx)?.into_iter()
			.map(|id| query::get_round_state_by_id(&tx, id)?.context("missing round in snapshot")
				.map(|round| crate::persist::models::SerdeRoundState::from(round.state()).into()))
			.collect::<anyhow::Result<Vec<_>>>()?;
		let movements = query::get_all_movements(&tx)?;
		let exiting = query::get_exit_vtxo_entries(&tx)?.into_iter()
			.filter(|e| e.state.kind() != crate::exit::ExitStateKind::Canceled)
			.map(|e| e.vtxo_id).collect();
		tx.commit()?;
		Ok(crate::round::RoundSpendSnapshot { vtxos, rounds, movements, exiting })
	}

	async fn init_wallet(&self, properties: &WalletProperties) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;

		query::set_properties(&tx, properties)?;

		tx.commit()?;
		Ok(())
	}

	#[cfg(feature = "onchain-bdk")]
	async fn initialize_bdk_wallet(&self) -> anyhow::Result<bdk_wallet::ChangeSet> {
	    let mut conn = self.connect()?;
		Ok(bdk_wallet::WalletPersister::initialize(&mut conn)?)
	}

	#[cfg(feature = "onchain-bdk")]
	async fn store_bdk_wallet_changeset(&self, changeset: &bdk_wallet::ChangeSet) -> anyhow::Result<()> {
	    let mut conn = self.connect()?;
		bdk_wallet::WalletPersister::persist(&mut conn, changeset)?;
		Ok(())
	}

	async fn read_properties(&self) -> anyhow::Result<Option<WalletProperties>> {
		let conn = self.connect()?;
		Ok(query::fetch_properties(&conn)?)
	}

	async fn set_server_pubkey(&self, server_pubkey: PublicKey) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::set_server_pubkey(&conn, &server_pubkey)?;
		Ok(())
	}

	async fn set_server_mailbox_pubkey(&self, server_mailbox_pubkey: PublicKey) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::set_server_mailbox_pubkey(&conn, &server_mailbox_pubkey)?;
		Ok(())
	}

	async fn create_new_movement(&self,
		status: MovementStatus,
		subsystem: &MovementSubsystem,
		time: jiff::Timestamp,
		action_id: Option<&str>,
	) -> anyhow::Result<MovementId> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		let movement_id = query::create_new_movement(&tx, status, subsystem, time, action_id)?;
		tx.commit()?;
		Ok(movement_id)
	}

	async fn get_or_create_movement_for_action(
		&self,
		subsystem: &MovementSubsystem,
		time: jiff::Timestamp,
		action_id: &str,
		update: MovementUpdate,
	) -> anyhow::Result<(MovementId, bool)> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		let result = query::get_or_create_movement_for_action(&tx, subsystem, time, action_id, update)?;
		tx.commit()?;
		Ok(result)
	}

	async fn get_movement_id_by_action(
		&self,
		action_id: &str,
	) -> anyhow::Result<Option<MovementId>> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		query::get_movement_id_by_action(&tx, action_id)
	}

	async fn link_existing_movement_to_action(
		&self, movement_id: MovementId, action_id: &str,
	) -> anyhow::Result<()> {
		let conn = self.connect()?;
		let updated = conn.execute(
			"UPDATE bark_movements SET action_id = ?1
			 WHERE id = ?2 AND (action_id IS NULL OR action_id = ?1)",
			(action_id, movement_id.0),
		)?;
		ensure!(updated == 1, "Lightning recovery movement has a different action owner");
		Ok(())
	}

	async fn unlink_movement_from_action(&self, action_id: &str) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::unlink_movement_from_action(&conn, action_id)
	}

	async fn update_movement(&self, movement: &Movement) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		query::update_movement(&tx, movement)?;
		tx.commit()?;
		Ok(())
	}

	async fn get_movement_by_id(&self, movement_id: MovementId) -> anyhow::Result<Movement> {
		let conn = self.connect()?;
		query::get_movement_by_id(&conn, movement_id)
	}

	async fn get_all_movements(&self) -> anyhow::Result<Vec<Movement>> {
		let conn = self.connect()?;
		query::get_all_movements(&conn)
	}

	async fn get_starting_lightning_recovery_movement_ids(&self) -> anyhow::Result<Vec<MovementId>> {
		query::get_starting_lightning_recovery_movement_ids(&self.connect()?)
	}

	async fn get_scoped_recovery_movement_ids(&self, ids: &[VtxoId])
		-> anyhow::Result<Vec<MovementId>>
	{
		if ids.is_empty() { return Ok(Vec::new()); }
		let conn = self.connect()?;
		query::get_scoped_recovery_movement_ids(&conn, ids)
	}

	async fn get_movements_by_payment_method(
		&self,
		payment_method: &PaymentMethod,
	) -> anyhow::Result<Vec<Movement>> {
		let conn = self.connect()?;
		query::get_movements_by_payment_method(&conn, payment_method)
	}

	async fn store_round_state(&self, round_state: &RoundState) -> anyhow::Result<RoundStateId> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		let id = query::store_round_state(&tx, round_state)?;
		if round_state.is_scheduled_waiting() {
			let holder = round_state.movement_id().context("scheduled acceptance requires its movement")?;
			for input in &round_state.participation().inputs {
				query::release_vtxo_lock(&tx, input.id(), Some(&VtxoLockHolder::from(holder)))?;
			}
		}
		tx.commit()?;
		Ok(id)
	}

	async fn retire_scheduled_round_for_exit(&self, id: RoundStateId, expected: &[VtxoId]) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		let stored = query::get_round_state_by_id(&tx, id)?.context("scheduled exit round missing")?;
		let state = stored.state();
		anyhow::ensure!(state.is_scheduled_waiting(), "scheduled exit is no longer waiting");
		let mid = state.movement_id().context("scheduled exit owner missing")?;
		let mut m = query::get_movement_by_id(&tx, mid)?;
		anyhow::ensure!(m.status == MovementStatus::Pending
			&& m.metadata.get("keychat_refresh_safety_version").and_then(|v| v.as_u64()) == Some(1)
			&& m.metadata.get("keychat_refresh_forfeit_started").and_then(|v| v.as_bool()) == Some(false), "scheduled exit has no pre-forfeit proof");
		// Keep the accepted remote terms as evidence. Only the reviewed subset
		// changes owner; spent, nonstandard and other payment inputs are untouched.
		let original_ids = state.participation().inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
		let mut exit_part = state.participation().clone();
		exit_part.inputs.retain(|v| expected.contains(&v.id()));
		exit_part.outputs.clear();
		let ids = exit_part.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
		anyhow::ensure!(exit_part.inputs.iter().all(|v| v.check_standard().is_ok()), "scheduled exit input is not standard");
		let inputs = query::get_wallet_vtxos_by_ids(&tx, &ids)?;
		anyhow::ensure!(inputs.len() == ids.len(), "scheduled exit input missing");
		anyhow::ensure!(inputs.iter().all(|input| input.state == VtxoState::Spendable || input.state == VtxoState::Locked { holder: Some(mid.into()) }), "scheduled exit input has another owner");
		query::update_vtxo_states_checked(&tx, &ids, VtxoState::Locked { holder: Some(mid.into()) }, &[VtxoStateKind::Spendable, VtxoStateKind::Locked])?;
		m.metadata.insert("keychat_scheduled_refresh_original_input_ids".into(), serde_json::json!(original_ids));
		m.metadata.insert("keychat_refresh_exit_participation".into(), serde_json::to_value(&exit_part)?);
		m.input_vtxos = ids;
		m.time.updated_at = jiff::Timestamp::now();
		if m.input_vtxos.is_empty() {
			m.status = MovementStatus::Canceled;
			m.time.completed_at = Some(m.time.updated_at);
		}
		m.metadata.insert("keychat_refresh_exit_intent".into(), serde_json::json!(true));
		m.metadata.insert("keychat_scheduled_refresh_invalidated".into(), serde_json::json!(true));
		m.metadata.remove("delegated_round_state");
		query::update_movement(&tx, &m)?;
		query::remove_round_state(&tx, id)?;
		tx.commit()?;
		Ok(())
	}

	async fn pause_scheduled_round(&self, id: RoundStateId, movement: MovementId) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		let stored = query::get_round_state_by_id(&tx, id)?.context("scheduled round missing")?;
		let mut state = stored.state().clone();
		anyhow::ensure!(state.movement_id() == Some(movement), "scheduled round owner changed");
		state.scheduled_waiting = false;
		query::update_round_state_data(&tx, id, &state)?;
		let mut m = query::get_movement_by_id(&tx, movement)?;
		m.metadata.insert("delegated_round_state".into(), serde_json::to_value(crate::persist::models::SerdeRoundState::from(&state))?);
		query::update_movement(&tx, &m)?;
		tx.commit()?;
		Ok(())
	}

	async fn activate_scheduled_round(&self, id: RoundStateId, movement: MovementId) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		let stored = query::get_round_state_by_id(&tx, id)?.context("scheduled round missing")?;
		let mut state = stored.state().clone();
		anyhow::ensure!(state.movement_id() == Some(movement), "scheduled round owner changed");
		let mut m = query::get_movement_by_id(&tx, movement)?;
		anyhow::ensure!(m.status == MovementStatus::Pending
			&& m.metadata.get("keychat_refresh_exit_intent").and_then(|v| v.as_bool()) != Some(true),
			"scheduled round no longer owns its inputs");
		state.scheduled_waiting = false;
		let ids = state.participation().inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
		query::update_vtxo_states_checked(&tx, &ids, VtxoState::Locked { holder: Some(movement.into()) }, VtxoStateKind::ALL)?;
		query::update_round_state_data(&tx, id, &state)?;
		m.metadata.insert("keychat_scheduled_refresh_waiting".into(), serde_json::json!(false));
		m.metadata.insert("delegated_round_state".into(), serde_json::to_value(crate::persist::models::SerdeRoundState::from(&state))?);
		query::update_movement(&tx, &m)?;
		tx.commit()?;
		Ok(())
	}

	async fn update_round_state(&self, state: &StoredRoundState) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::update_round_state(&conn, state)?;
		Ok(())
	}

	async fn remove_round_state(&self, round_state: &StoredRoundState) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::remove_round_state(&conn, round_state.id())?;
		Ok(())
	}

	async fn get_round_state_by_id(&self, id: RoundStateId) -> anyhow::Result<Option<StoredRoundState<Unlocked>>> {
		let conn = self.connect()?;
		query::get_round_state_by_id(&conn, id)
	}

	async fn get_pending_round_state_ids(&self) -> anyhow::Result<Vec<RoundStateId>> {
		let conn = self.connect()?;
		query::get_pending_round_state_ids(&conn)
	}

	async fn store_vtxos(
		&self,
		vtxos: &[(&Vtxo<Full>, &VtxoState)],
	) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;

		for (vtxo, state) in vtxos {
			query::store_vtxo_with_initial_state(&tx, vtxo, state)?;
		}
		tx.commit()?;
		Ok(())
	}

	async fn get_wallet_vtxo(&self, id: VtxoId) -> anyhow::Result<Option<WalletVtxo>> {
		let conn = self.connect()?;
		query::get_wallet_vtxo_by_id(&conn, id)
	}

	async fn get_wallet_vtxos(&self, ids: &[VtxoId]) -> anyhow::Result<Vec<WalletVtxo>> {
		let conn = self.connect()?;
		query::get_wallet_vtxos_by_ids(&conn, ids)
	}

	async fn get_all_vtxos(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		let conn = self.connect()?;
		query::get_all_vtxos(&conn)
	}

	/// Get all VTXOs that are in one of the provided states
	async fn get_vtxos_by_state(&self, state: &[VtxoStateKind]) -> anyhow::Result<Vec<WalletVtxo>> {
		let conn = self.connect()?;
		query::get_vtxos_by_state(&conn, state)
	}

	async fn has_spent_vtxo(&self, id: VtxoId) -> anyhow::Result<bool> {
		let conn = self.connect()?;
		let state : Option<VtxoState> = query::get_vtxo_state(&conn, id)?;
		let result = state.map(|s| s == VtxoState::Spent).unwrap_or(false);
		Ok(result)
	}

	async fn get_full_vtxo(&self, id: VtxoId) -> anyhow::Result<Option<Vtxo<Full>>> {
		let conn = self.connect()?;
		query::get_full_vtxo_by_id(&conn, id)
	}

	async fn get_full_vtxos(&self, ids: &[VtxoId]) -> anyhow::Result<Vec<Vtxo<Full>>> {
		let conn = self.connect()?;
		query::get_full_vtxos_by_ids(&conn, ids)
	}

	async fn remove_vtxo(&self, id: VtxoId) -> anyhow::Result<Option<Vtxo<Full>>> {
		let mut conn = self.connect()?;
		let tx = conn.transaction().context("Failed to start transaction")?;
		let result = query::delete_vtxo(&tx, id);
		tx.commit().context("Failed to commit transaction")?;
		result
	}

	async fn store_vtxo_key(&self, index: u32, public_key: PublicKey) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::store_vtxo_key(&conn, index, public_key)
	}

	async fn store_vtxo_keys(&self, keys: &[(u32, PublicKey)]) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction().context("Failed to start transaction")?;
		query::store_vtxo_keys(&tx, keys)?;
		tx.commit().context("Failed to commit transaction")
	}

	async fn get_last_vtxo_key_index(&self) -> anyhow::Result<Option<u32>> {
		let conn = self.connect()?;
		query::get_last_vtxo_key_index(&conn)
	}

	async fn get_public_key_idx(&self, public_key: &PublicKey) -> anyhow::Result<Option<u32>> {
		let conn = self.connect()?;
		query::get_public_key_idx(&conn, public_key)
	}

	async fn get_mailbox_checkpoint(&self) -> anyhow::Result<u64> {
		let conn = self.connect()?;
		query::get_mailbox_checkpoint(&conn)
	}

	async fn store_mailbox_checkpoint(&self, checkpoint: u64) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::store_mailbox_checkpoint(&conn, checkpoint)?;
		Ok(())
	}

	async fn upsert_wallet_action_checkpoint(
		&self,
		id: &WalletActionId,
		checkpoint: &WalletActionCheckpoint,
	) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::upsert_wallet_action_checkpoint(&conn, id, checkpoint)
	}

	async fn store_wallet_action_retry(
		&self,
		id: &WalletActionId,
		checkpoint: &WalletActionCheckpoint,
	) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		query::unlink_movement_from_action(&tx, id)?;
		query::upsert_wallet_action_checkpoint(&tx, id, checkpoint)?;
		tx.commit()?;
		Ok(())
	}

	async fn get_wallet_action_checkpoint(
		&self,
		id: &WalletActionId,
	) -> anyhow::Result<Option<WalletActionCheckpoint>> {
		let conn = self.connect()?;
		query::get_wallet_action_checkpoint(&conn, id)
	}

	async fn get_all_wallet_action_checkpoints(
		&self,
	) -> anyhow::Result<Vec<WalletActionCheckpoint>> {
		let conn = self.connect()?;
		query::get_all_wallet_action_checkpoints(&conn)
	}

	async fn remove_wallet_action_checkpoint(
		&self,
		id: &WalletActionId,
	) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::remove_wallet_action_checkpoint(&conn, id)
	}

	async fn store_board(&self, board: &StoredBoard) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::store_board(&conn, board)
	}

	async fn get_board(&self, action_id: &WalletActionId) -> anyhow::Result<Option<StoredBoard>> {
		let conn = self.connect()?;
		query::get_board(&conn, action_id)
	}

	async fn record_paid_invoice(
		&self,
		payment_hash: PaymentHash,
		preimage: Preimage,
	) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::record_paid_invoice(&conn, payment_hash, preimage)
	}

	async fn get_paid_invoice(
		&self,
		payment_hash: PaymentHash,
	) -> anyhow::Result<Option<PaidInvoice>> {
		let conn = self.connect()?;
		query::get_paid_invoice(&conn, payment_hash)
	}

	async fn record_settled_lightning_receive(
		&self,
		payment_hash: PaymentHash,
		preimage: Preimage,
		invoice: &Bolt11Invoice,
		amount: Amount,
	) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::record_settled_lightning_receive(&conn, payment_hash, preimage, invoice, amount, false)
	}

	async fn get_settled_lightning_receive(
		&self,
		payment_hash: PaymentHash,
	) -> anyhow::Result<Option<SettledLightningReceive>> {
		let conn = self.connect()?;
		query::get_settled_lightning_receive(&conn, payment_hash)
	}

	async fn record_lightning_receive_exit_witness(
		&self, hash: PaymentHash, preimage: Preimage, invoice: &Bolt11Invoice, amount: Amount,
	) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::record_settled_lightning_receive(&conn, hash, preimage, invoice, amount, true)
	}

	async fn lightning_receive_exit_witness(&self, hash: PaymentHash) -> anyhow::Result<Option<Preimage>> {
		let conn = self.connect()?;
		query::lightning_receive_exit_witness(&conn, hash)
	}

	async fn store_exit_vtxo_entry(&self, exit: &StoredExit) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		query::store_exit_vtxo_entry(&tx, exit)?;
		tx.commit()?;
		Ok(())
	}

	async fn start_exit_checked(
		&self,
		mut exit: StoredExit,
		expected_state: &VtxoState,
		update: MovementUpdate,
	) -> anyhow::Result<(StoredExit, bool)> {
		let mut conn = self.connect()?;
		let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
		if let Some(existing) = query::get_exit_vtxo_entry(&tx, &exit.vtxo_id)? {
			if existing.state.kind() != ExitStateKind::Canceled {
				return Ok((existing, false));
			}
		}
		let input = query::get_wallet_vtxo_by_id(&tx, exit.vtxo_id)?
			.context("reviewed exit input missing")?;
		anyhow::ensure!(input.state == *expected_state, "Ark exit input owner changed; review the exit again");
		let subsystem = MovementSubsystem {
			name: crate::subsystem::Subsystem::EXIT.as_name().into(),
			kind: crate::subsystem::ExitMovement::Exit.to_string(),
		};
		let mut action = format!("exit:{}", exit.vtxo_id);
		let (mid, created) = loop {
			let result = query::get_or_create_movement_for_action(
				&tx, &subsystem, jiff::Timestamp::now(), &action, update.clone())?;
			if query::get_movement_by_id(&tx, result.0)?.status == MovementStatus::Pending {
				break result;
			}
			action = format!("exit:{}:after:{}", exit.vtxo_id, result.0);
		};
		let mut movement = query::get_movement_by_id(&tx, mid)?;
		movement.metadata.insert("keychat_force_exit_input_reserved".into(), serde_json::json!(true));
		query::update_movement(&tx, &movement)?;
		exit.movement_id = Some(mid);
		query::store_exit_vtxo_entry(&tx, &exit)?;
		tx.commit()?;
		Ok((exit, created))
	}

	async fn remove_exit_vtxo_entry(&self, id: &VtxoId) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		query::remove_exit_vtxo_entry(&tx, &id)?;
		tx.commit()?;
		Ok(())
	}

	async fn get_exit_vtxo_entries(&self) -> anyhow::Result<Vec<StoredExit>> {
		let conn = self.connect()?;
		query::get_exit_vtxo_entries(&conn)
	}

	async fn get_exit_vtxo_entries_with_states(
		&self,
		states: &[ExitStateKind],
	) -> anyhow::Result<Vec<StoredExit>> {
		let conn = self.connect()?;
		query::get_exit_vtxo_entries_with_states(&conn, states)
	}

	async fn get_exit_vtxo_entry(&self, id: &VtxoId) -> anyhow::Result<Option<StoredExit>> {
		let conn = self.connect()?;
		query::get_exit_vtxo_entry(&conn, id)
	}

	async fn get_exit_vtxo_entries_by_ids(&self, ids: &[VtxoId]) -> anyhow::Result<Vec<StoredExit>> {
		if ids.is_empty() { return Ok(Vec::new()); }
		query::get_exit_vtxo_entries_by_ids(&self.connect()?, ids)
	}

	async fn store_exit_child_tx(
		&self,
		exit_txid: Txid,
		child_tx: &bitcoin::Transaction,
		origin: ExitTxOrigin,
	) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		query::store_exit_child_tx(&tx, exit_txid, child_tx, origin)?;
		tx.commit()?;
		Ok(())
	}

	async fn get_exit_child_tx(
		&self,
		exit_txid: Txid,
	) -> anyhow::Result<Option<(bitcoin::Transaction, ExitTxOrigin)>> {
		let conn = self.connect()?;
		query::get_exit_child_tx(&conn, exit_txid)
	}

	async fn update_vtxo_state_checked(
		&self,
		vtxo_id: VtxoId,
		new_state: VtxoState,
		allowed_old_states: &[VtxoStateKind]
	) -> anyhow::Result<WalletVtxo> {
		let conn = self.connect()?;
		query::update_vtxo_state_checked(&conn, vtxo_id, new_state, allowed_old_states)
	}

	async fn release_vtxo_lock(
		&self,
		vtxo_id: VtxoId,
		holder: Option<&VtxoLockHolder>,
	) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::release_vtxo_lock(&conn, vtxo_id, holder)
	}

	async fn update_vtxo_states_checked(
		&self,
		vtxo_ids: &[VtxoId],
		new_state: VtxoState,
		allowed_old_states: &[VtxoStateKind],
	) -> anyhow::Result<()> {
		let mut conn = self.connect()?;
		let tx = conn.transaction()?;
		query::update_vtxo_states_checked(&tx, vtxo_ids, new_state, allowed_old_states)?;
		tx.commit()?;
		Ok(())
	}

	async fn mark_vtxos_registered(&self, vtxo_ids: &[VtxoId]) -> anyhow::Result<()> {
		let conn = self.connect()?;
		query::mark_vtxos_registered(&conn, vtxo_ids)
	}

	async fn get_unregistered_vtxo_ids(&self) -> anyhow::Result<Vec<VtxoId>> {
		let conn = self.connect()?;
		query::get_unregistered_vtxo_ids(&conn)
	}

}

#[cfg(any(test, doc))]
pub mod helpers {
	use std::path::PathBuf;
	use std::str::FromStr;

	use rusqlite::Connection;

	/// Creates an in-memory sqlite connection.
	///
	/// It returns a [PathBuf] and a [Connection].
	/// The user should ensure the [Connection] isn't dropped
	/// until the test completes. If all connections are dropped during
	/// the test the entire database might be cleared.
	#[cfg(any(test, feature = "rand"))]
	pub fn in_memory_db() -> (PathBuf, Connection) {
		use rand::{distr, RngExt};

		// All tests run in the same process and share the same
		// cache. To ensure that each call to `in_memory` results
		// in a new database a random file-name is generated.
		//
		// This database is deleted once all connections are dropped
		let mut rng = rand::rng();
		let filename: String = (&mut rng).sample_iter(distr::Alphanumeric)
			.take(16).map(char::from).collect();

		let connection_string = format!("file:{}?mode=memory&cache=shared", filename);
		let pathbuf = PathBuf::from_str(&connection_string).unwrap();

		let conn = Connection::open(pathbuf.clone()).unwrap();
		(pathbuf.clone(), conn)
	}
}

#[cfg(test)]
mod test {
	use ark::ProtocolEncoding;
	use ark::test_util::VTXO_VECTORS;

	use crate::{persist::sqlite::helpers::in_memory_db, vtxo::VtxoState};

	use super::*;

	fn tmp_db(name: &str) -> PathBuf {
		let path = std::env::temp_dir().join(format!(
			"bark-read-wallet-identity-{}-{}.sqlite", name, std::process::id(),
		));
		let _ = std::fs::remove_file(&path);
		path
	}

	#[tokio::test]
	async fn read_wallet_identity_reads_an_initialized_wallet() {
		let path = tmp_db("init");
		let key = "raw:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
		let db = SqliteClient::open_with_key(&path, key).unwrap();
		assert_eq!(SqliteClient::read_wallet_identity_with_key(&path, key).unwrap(), None, "a wallet before init");

		let fingerprint = Fingerprint::from_str("deadbeef").unwrap();
		db.init_wallet(&WalletProperties {
			network: Network::Signet,
			fingerprint,
			server_pubkey: None,
			server_mailbox_pubkey: None,
		}).await.unwrap();
		let identity = SqliteClient::read_wallet_identity_with_key(&path, key).unwrap();
		assert_eq!(identity, Some((Network::Signet, fingerprint)));
		assert!(SqliteClient::read_wallet_identity(&path).is_err());
		assert!(SqliteClient::read_wallet_identity_with_key(&path, "pw:wrong").is_err());
		std::fs::remove_file(&path).unwrap();
	}

	/// Neither a database of something else nor a corrupt file is migrated,
	/// and only the corrupt file is an error.
	#[test]
	fn read_wallet_identity_changes_nothing() {
		let path = tmp_db("unrelated");
		rusqlite::Connection::open(&path).unwrap()
			.execute_batch("CREATE TABLE unrelated (x INTEGER);").unwrap();
		let before = std::fs::read(&path).unwrap();
		assert_eq!(SqliteClient::read_wallet_identity(&path).unwrap(), None);
		assert_eq!(std::fs::read(&path).unwrap(), before, "reading changed the database");
		std::fs::remove_file(&path).unwrap();

		let path = tmp_db("corrupt");
		std::fs::write(&path, b"this is not a sqlite file").unwrap();
		assert!(SqliteClient::read_wallet_identity(&path).is_err());
		std::fs::remove_file(&path).unwrap();

		let path = tmp_db("missing");
		assert!(SqliteClient::read_wallet_identity(&path).is_err());
		assert!(!path.exists(), "reading created the database");
	}

	#[tokio::test]
	async fn test_add_and_retrieve_vtxos() {
		let vtxo_1 = &VTXO_VECTORS.board_vtxo;
		let vtxo_2 = &VTXO_VECTORS.arkoor_htlc_out_vtxo;
		let vtxo_3 = &VTXO_VECTORS.round2_vtxo;

		let (cs, conn) = in_memory_db();
		let db = SqliteClient::open(cs).unwrap();

		db.store_vtxos(&[
			(vtxo_1, &VtxoState::Spendable), (vtxo_2, &VtxoState::Spendable)
		]).await.unwrap();

		// Check that vtxo-1 can be retrieved from the database. Listings
		// return the bare form, so compare against `to_bare()`.
		let vtxo_1_db = db.get_wallet_vtxo(vtxo_1.id()).await.expect("No error").expect("A vtxo was found");
		assert_eq!(vtxo_1_db.vtxo, vtxo_1.to_bare());

		// Hydrating to full should round-trip back to the original bytes.
		let vtxo_1_full = db.get_full_vtxo(vtxo_1.id()).await.unwrap().unwrap();
		assert_eq!(vtxo_1_full.serialize(), vtxo_1.serialize());

		// Verify that vtxo 3 is not in the database
		assert!(db.get_wallet_vtxo(vtxo_3.id()).await.expect("No error").is_none());

		// Verify that we have two entries in the database
		let vtxos = db.get_vtxos_by_state(&[VtxoStateKind::Spendable]).await.unwrap();
		assert_eq!(vtxos.len(), 2);
		assert!(vtxos.iter().any(|v| v.vtxo == vtxo_1.to_bare()));
		assert!(vtxos.iter().any(|v| v.vtxo == vtxo_2.to_bare()));
		assert!(!vtxos.iter().any(|v| v.vtxo == vtxo_3.to_bare()));

		// Verify that we can mark a vtxo as spent
		db.update_vtxo_state_checked(
			vtxo_1.id(), VtxoState::Spent, &VtxoStateKind::UNSPENT_STATES,
		).await.unwrap();

		let vtxos = db.get_vtxos_by_state(&[VtxoStateKind::Spendable]).await.unwrap();
		assert_eq!(vtxos.len(), 1);

		// Add the third entry to the database
		db.store_vtxos(&[(vtxo_3, &VtxoState::Spendable)]).await.unwrap();

		let vtxos = db.get_vtxos_by_state(&[VtxoStateKind::Spendable]).await.unwrap();
		assert_eq!(vtxos.len(), 2);
		assert!(vtxos.iter().any(|v| v.vtxo == vtxo_2.to_bare()));
		assert!(vtxos.iter().any(|v| v.vtxo == vtxo_3.to_bare()));

		conn.close().unwrap();
	}

	#[test]
	fn sqlite_open_without_key_rejects_disk_database() {
		let tempdir = tempfile::tempdir().unwrap();
		let db_path = tempdir.path().join("bark.sqlite");

		let err = SqliteClient::open(&db_path).unwrap_err();

		assert!(
			err.to_string().contains("SQLCipher key"),
			"unexpected error: {err}",
		);
		assert!(
			!db_path.exists(),
			"unencrypted Bark DB should not be created at {}",
			db_path.display(),
		);
	}

	#[test]
	fn sqlite_open_with_key_encrypts_database_and_rejects_wrong_key() {
		let tempdir = tempfile::tempdir().unwrap();
		let db_path = tempdir.path().join("bark.sqlite");
		let key = "raw:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
		let wrong_key = "raw:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

		drop(SqliteClient::open_with_key(&db_path, key).unwrap());

		let bytes = std::fs::read(&db_path).unwrap();
		assert!(
			!bytes.starts_with(b"SQLite format 3\0"),
			"encrypted Bark DB must not have a plaintext SQLite header",
		);
		assert!(
			SqliteClient::open_with_key(&db_path, wrong_key).is_err(),
			"wrong SQLCipher key must not open the Bark DB",
		);
	}

	#[test]
	fn sqlite_schema_check_reads_encrypted_keys_without_changing_database() {
		let dir = tempfile::tempdir().unwrap();
		let revealed = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".parse().unwrap();
		let absent = "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".parse().unwrap();
		for (file, key, wrong_key) in [
			("raw.sqlite", "raw:0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			 "raw:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"),
			("passphrase.sqlite", "pw:test passphrase with 'quotes'", "pw:wrong passphrase"),
		] {
			let path = dir.path().join(file);
			let wallet = SqliteClient::open_with_key(&path, key).unwrap();
			query::store_vtxo_key(&wallet.connect().unwrap(), 0, revealed).unwrap();
			drop(wallet);
			let bytes = std::fs::read(&path).unwrap();
			assert!(SqliteClient::has_revealed_vtxo_key(&path, key, &revealed).unwrap());
			assert!(!SqliteClient::has_revealed_vtxo_key(&path, key, &absent).unwrap());
			assert!(SqliteClient::has_revealed_vtxo_key(&path, wrong_key, &revealed).is_err());
			assert_eq!(std::fs::read(&path).unwrap(), bytes);
			drop(SqliteClient::open_with_key(&path, key).unwrap());
		}
	}

	#[test]
	fn sqlite_rejects_invalid_key_formats_before_opening_disk_database() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("bark.sqlite");
		for (key, error_message) in [
			("unprefixed", "key must be prefixed"),
			("pw:", "key cannot be empty"),
			("raw:abcd", "exactly 64 hex chars"),
			("raw:z123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "only hex chars"),
		] {
			let err = SqliteClient::open_with_key(&path, key).unwrap_err();
			assert!(err.to_string().contains(error_message), "unexpected error: {err}");
			assert!(!path.exists());
		}
	}

	#[tokio::test]
	#[cfg(feature = "onchain-bdk")]
	async fn test_create_wallet_then_load() {
		use bdk_wallet::chain::DescriptorExt;

		let (connection_string, conn) = in_memory_db();

		let db = SqliteClient::open(connection_string).unwrap();
		let network = bitcoin::Network::Testnet;

		let seed = bip39::Mnemonic::generate(12).unwrap().to_seed("");
		let xpriv = bitcoin::bip32::Xpriv::new_master(network, &seed).unwrap();

		let desc = format!("tr({}/84'/0'/0'/*)", xpriv);

		// need to call init before we call store
		let _ = db.initialize_bdk_wallet().await.unwrap();
		let mut created = bdk_wallet::Wallet::create_single(desc.clone())
			.network(network)
			.create_wallet_no_persist()
			.unwrap();
		db.store_bdk_wallet_changeset(&created.take_staged().unwrap()).await.unwrap();

		let loaded = {
			let changeset = db.initialize_bdk_wallet().await.unwrap();
			bdk_wallet::Wallet::load()
				.descriptor(bdk_wallet::KeychainKind::External, Some(desc.clone()))
				.check_network(network)
				.load_wallet_no_persist(changeset)
				.unwrap()
		};

		assert!(loaded.is_some());
		assert_eq!(
			created.public_descriptor(bdk_wallet::KeychainKind::External).descriptor_id(),
			loaded.unwrap().public_descriptor(bdk_wallet::KeychainKind::External).descriptor_id()
		);

		// Explicitly close the connection here
		// This ensures the database isn't dropped during the test
		conn.close().unwrap();
	}

	async fn setup_persister_test(_: &str) -> (Connection, SqliteClient) {
		let (cs, conn) = helpers::in_memory_db();
		let sqlite = SqliteClient::open(cs).unwrap();
		(conn, sqlite)
	}

	crate::persist::test_suite::bark_persister_tests!(setup_persister_test);

	#[tokio::test]
	async fn bitcoin_send_checkpoints_match_persistence_backends() {
		let (_guard, sqlite) = setup_persister_test("bitcoin_send").await;
		let memory = crate::persist::adaptor::StorageAdaptorWrapper::new(
			crate::persist::adaptor::memory::MemoryStorageAdaptor::new(),
		);
		crate::persist::test_suite::bitcoin_send::run(&sqlite, &memory).await;
	}
}

#[cfg(test)]
mod upgrade_tests;

#[cfg(all(test, feature = "onchain-bdk"))]
mod upgrade_080_tests;
