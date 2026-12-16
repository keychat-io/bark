//! Wallet recovery from seed.
//!
//! Two sources are combined to rebuild the VTXO set.
//!
//! The server can list the VTXOs owned by the children of the wallet's VTXO
//! xpub (see [`Wallet::vtxo_xpub`]), each with its body, its spend state and
//! the child index of its key. That needs no backup from the old wallet and no
//! gap limit on our side: the server scans a fixed range of key indices per
//! request, stops after a run of unused keys, and the wallet requests the next
//! range while the server reports that more VTXOs may follow.
//!
//! As a wallet creates or receives VTXOs it also posts their ids to a mailbox
//! keyed by a dedicated, seed-derived recovery key (see
//! [`Wallet::post_recovery_vtxo_ids`]). Recovering the seed re-derives that key
//! and reads back every posted id. The regular mailbox's arkoor messages are
//! replayed too, since the recovery post is best-effort and a VTXO can be
//! missing there.
//!
//! Recovery runs as a wallet action ([`crate::actions::recovery`]) that is
//! started when a wallet is created from a seed and resumed by every sync until
//! no VTXO is left undecided.
//!
//! Note that recovery is a trusted process. The server can withhold VTXOs
//! or may falsely represent spendable VTXOs as spent. Its word on the spend
//! state is final: a VTXO it reports spent is stored spent without being
//! validated, and only a VTXO it reports spendable is validated and checked
//! against the chain. Prefer to maintain back-ups and use recovery from the
//! mnemonic as a last resort.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;

use anyhow::Context;
use bitcoin::Amount;
use bitcoin::secp256k1::Keypair;
use log::{debug, info, trace, warn};

use ark::{ProtocolEncoding, Vtxo, VtxoId};
use ark::mailbox::MailboxAuthorization;
use ark::recovery::XpubRecoveryAuthorization;
use ark::vtxo::Full;
use server_rpc::{protos, TryFromBytes, MAX_NB_VTXO_IDS};
use server_rpc::protos::VtxoSpendState;
use server_rpc::protos::mailbox_server::mailbox_message::Message;

use crate::{ServerConnection, Wallet};
use crate::actions::DriveMode;
use crate::actions::recovery::{
	recovery_lock_holder, reveal_vtxo_keys_up_to, Progress, Recovery, RecoveryMailbox,
	NB_NORMAL_CHILDREN, RECOVERY_ACTION_ID,
};
use crate::mailbox::{MAILBOX_PROCESSING_LOCK_KEY, MAILBOX_PROCESSING_LOCK_TIMEOUT};
use crate::vtxo::{
	ServerStatusAdoption, VtxoLockHolder, VtxoState, VtxoStateKind, VtxoValidationError, WalletVtxo,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitChainEvidence { None, OwnLeaf, AncestorOnly }

/// A fresh, network-verified recovery transport. It never enters the ordinary
/// wallet connection cell or updates a wallet's permanent server pin.
pub struct RecoveryEndpoint {
	connection: ServerConnection,
	info: ark::ArkInfo,
	network: bitcoin::Network,
	address: String,
	source_binding_trusted: bool,
	expected_epoch_pin: Option<bitcoin::secp256k1::PublicKey>,
}
impl RecoveryEndpoint {
	pub async fn connect(
		config: &crate::Config,
		network: bitcoin::Network,
	) -> anyhow::Result<Self> {
		let connection = Wallet::connect_to_server(config, network).await?;
		let info = connection.ark_info().await;
		// A recovery transport never schedules refreshes for the historical epoch.
		crate::check_ark_info_safe(&info, config.vtxo_exit_margin, bitcoin_ext::BlockDelta::ZERO)?;
		Ok(Self {
			connection,
			info,
			network,
			address: config.server_address.clone(),
			source_binding_trusted: false,
			expected_epoch_pin: None,
		})
	}
	pub fn server_pubkey(&self) -> bitcoin::secp256k1::PublicKey {
		self.info.server_pubkey
	}

	/// Bind an embedding client's source authorization to this connection. The
	/// caller must establish source trust independently of the advertised key.
	pub fn authorize_epoch_recovery(
		&mut self,
		expected_transport_pin: bitcoin::secp256k1::PublicKey,
		source_binding_trusted: bool,
		expected_epoch_pin: Option<bitcoin::secp256k1::PublicKey>,
	) -> anyhow::Result<()> {
		self.source_binding_trusted = false;
		self.expected_epoch_pin = None;
		anyhow::ensure!(self.server_pubkey() == expected_transport_pin,
			"recovery transport key changed after source approval");
		self.source_binding_trusted = source_binding_trusted;
		self.expected_epoch_pin = expected_epoch_pin;
		Ok(())
	}
	fn ensure_wallet(&self, wallet: &Wallet, network: bitcoin::Network) -> anyhow::Result<()> {
		anyhow::ensure!(
			self.network == network && self.address == wallet.inner.config.server_address,
			"recovery endpoint does not match wallet source"
		);
		Ok(())
	}
}

/// Local key matching is evidence for replay, never proof that a VTXO is spendable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryKeyEvidence {
	pub digest: [u8; 32],
	pub matched: u32,
	pub remaining: u32,
}

pub struct EpochRecoveryProbe {
	report: RecoveryReport,
	network: bitcoin::Network,
	xpub: bitcoin::bip32::Xpub,
	verified_keys: HashSet<bitcoin::secp256k1::PublicKey>,
	address: String,
	transport_key: bitcoin::secp256k1::PublicKey,
	mailbox_key: bitcoin::secp256k1::PublicKey,
}
impl EpochRecoveryProbe {
	pub fn report(&self) -> &RecoveryReport {
		&self.report
	}
	pub fn server_pubkey(&self) -> Option<bitcoin::secp256k1::PublicKey> {
		(self.verified_keys.len() == 1).then(|| {
			*self
				.verified_keys
				.iter()
				.next()
				.expect("single verified key")
		})
	}
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryMode {
	Inspect,
	Apply,
}
struct RecoveryScope<'a> {
	endpoint: &'a RecoveryEndpoint,
	mode: RecoveryMode,
	pinned: Option<bitcoin::secp256k1::PublicKey>,
	verified_keys: HashSet<bitcoin::secp256k1::PublicKey>,
	// Keep quarantine across xpub, mailbox, and replay of earlier evidence.
	pending_confirmation: HashSet<VtxoId>,
	// An untrusted source may disagree with itself across pages. Adopt its
	// Spendable candidates only after checking all discovery paths.
	deferred_spendable: HashSet<VtxoId>,
}
impl RecoveryScope<'_> {
	fn cooperative(&self) -> bool {
		self.endpoint.source_binding_trusted && self.pinned == Some(self.endpoint.server_pubkey())
	}
	fn accepts_terminal_status(&self, vtxo: &Vtxo<Full>) -> bool {
		self.endpoint.source_binding_trusted && self.endpoint.server_pubkey() == vtxo.server_pubkey()
	}
	fn recover_round(&self, vtxo: &Vtxo<Full>, unclaimed: bool) -> bool {
		self.mode == RecoveryMode::Apply
			&& self.cooperative()
			&& self.pinned == Some(vtxo.server_pubkey())
			&& unclaimed
			&& vtxo.unlock_hash().is_some()
	}
}


enum RecoveryOrigin<'a> {
	Checkpoint(&'a Option<VtxoLockHolder>),
	Epoch { release_quarantine: bool },
}

/// How many answered attempts a VTXO gets before recovery gives up on it.
///
/// Only an attempt the server or the chain answered without deciding counts, so
/// an outage does not use it up. A drive makes up to four attempts per VTXO.
pub const MAX_RECOVERY_ATTEMPTS: u32 = 40;

/// VTXO ids, each with its amount when the body is known, ordered by id.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReportEntry(BTreeMap<VtxoId, Option<Amount>>);

impl RecoveryReportEntry {
	pub fn is_empty(&self) -> bool {
		self.0.is_empty()
	}

	pub fn len(&self) -> usize {
		self.0.len()
	}

	pub fn ids(&self) -> impl Iterator<Item = VtxoId> {
		self.0.keys().cloned()
	}

	pub fn total_amount(&self) -> Amount {
		self.0.values().filter_map(|a| *a).sum()
	}

	pub fn contains(&self, vtxo_id: VtxoId) -> bool {
		self.0.contains_key(&vtxo_id)
	}

	/// Up to `limit` ids that come after `after`, or from the first id when
	/// `after` is `None`, in id order.
	pub(crate) fn ids_after(&self, after: Option<VtxoId>, limit: usize) -> Vec<VtxoId> {
		let range = match after {
			Some(after) => self.0.range((Bound::Excluded(after), Bound::Unbounded)),
			None => self.0.range(..),
		};
		range.take(limit).map(|(id, _)| *id).collect()
	}

	fn insert(&mut self, vtxo_id: VtxoId, amount: Option<Amount>) {
		if !self.0.contains_key(&vtxo_id) {
			self.0.insert(vtxo_id, amount);
		}
	}

	fn remove(&mut self, vtxo_id: VtxoId) {
		self.0.remove(&vtxo_id);
	}
}

/// Summary of a recovery scan over the mailboxes.
///
/// `skipped` vs `failed` is the load-bearing distinction: a `skipped` VTXO was
/// *decided* not to be spendable (spent, exited on-chain, or reported
/// non-spendable), whereas a `failed` VTXO could not be decided due to an error.
/// A non-empty `failed` or `foreign` set means funds may be missing, so it must
/// not be taken for a complete recovery. Ids are kept (not counted) so a caller
/// can log or retry the exact VTXOs.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
	#[serde(default)]
	malformed: bool,
	#[serde(default)]
	scan_finished: bool,
	#[serde(default)]
	has_activity: bool,
	/// True after the xpub lookup, false for the typed Unimplemented fallback.
	#[serde(default)]
	xpub_supported: Option<bool>,
	/// Spendable VTXOs that were successfully re-imported.
	recovered: RecoveryReportEntry,
	/// VTXOs deliberately left out: reported spent or still in-flight by the
	/// server, or invalid.
	skipped: RecoveryReportEntry,
	/// VTXOs recovery could not decide on: the fetch, validation, or status
	/// request failed.
	failed: RecoveryReportEntry,
	/// VTXOs found in the mailbox whose key we could not derive within the gap
	/// limit. Only the seed owner can post here, so these are most likely our own
	/// VTXOs whose key sits beyond the gap limit; their presence means funds may
	/// be missing and the scan can't be reported complete. Also holds VTXOs from
	/// the xpub lookup whose reported key index does not derive their key.
	foreign: RecoveryReportEntry,
	/// Discovered and held for a trusted status or proof of its own exit.
	#[serde(default, skip_serializing_if = "RecoveryReportEntry::is_empty")]
	pending_confirmation: RecoveryReportEntry,
	/// VTXOs that have been fully exited on-chain.
	exited: RecoveryReportEntry,
	/// VTXO ids the server reported as unknown. Recovery trusts the server, so
	/// these are not retried.
	not_found: RecoveryReportEntry,
	/// VTXOs recovery gave up on after [`MAX_RECOVERY_ATTEMPTS`] failed attempts.
	/// One with a stored body stays locked, as it may be spent, and a later
	/// recovery tries it again.
	#[serde(default)]
	abandoned: RecoveryReportEntry,
	/// The failed attempts so far of each VTXO in `failed`.
	#[serde(default)]
	attempts: BTreeMap<VtxoId, u32>,
}

impl RecoveryReport {
	pub fn confirmed_empty(&self) -> bool {
		self.scan_finished
			&& self.xpub_supported == Some(true)
			&& self.is_complete()
			&& !self.has_activity()
	}
	pub fn has_activity(&self) -> bool {
		self.has_activity
			|| !self.recovered.is_empty()
			|| !self.skipped.is_empty()
			|| !self.failed.is_empty()
			|| !self.foreign.is_empty()
			|| !self.pending_confirmation.is_empty()
			|| !self.exited.is_empty()
			|| !self.not_found.is_empty()
			|| !self.abandoned.is_empty()
	}
	pub fn xpub_supported(&self) -> Option<bool> { self.xpub_supported }

	pub(crate) fn note_xpub_support(&mut self, supported: bool) {
		self.xpub_supported = Some(supported);
	}

	pub(crate) fn note_scan_finished(&mut self) {
		self.scan_finished = true;
	}

	pub(crate) fn note_malformed(&mut self) {
		self.malformed = true;
	}
	/// Whether the scan accounted for every VTXO in the mailbox.
	///
	/// A `failed`, `abandoned` or `foreign` VTXO means funds may be missing, so
	/// none may be present. `failed` is retryable; a `foreign` id instead needs a
	/// wider gap limit to be matched.
	/// An epoch recovery VTXO pending confirmation is already discovered and
	/// remains unavailable until independent evidence resolves its status.
	pub fn is_complete(&self) -> bool {
		!self.malformed && self.failed.is_empty() && self.abandoned.is_empty() && self.foreign.is_empty()
	}

	/// Whether the VTXO is in any entry of the report.
	pub fn contains(&self, vtxo_id: VtxoId) -> bool {
		self.recovered.contains(vtxo_id) || self.skipped.contains(vtxo_id) ||
			self.failed.contains(vtxo_id) || self.foreign.contains(vtxo_id) ||
			self.exited.contains(vtxo_id) || self.not_found.contains(vtxo_id) ||
			self.abandoned.contains(vtxo_id) || self.pending_confirmation.contains(vtxo_id)
	}

	/// Whether this scan already handled the VTXO, whatever the outcome.
	pub fn seen(&self, vtxo_id: VtxoId) -> bool {
		self.recovered.contains(vtxo_id)
			|| self.skipped.contains(vtxo_id)
			|| self.failed.contains(vtxo_id)
			|| self.foreign.contains(vtxo_id)
			|| self.exited.contains(vtxo_id)
	}

	pub fn recovered(&self) -> &RecoveryReportEntry {
		&self.recovered
	}

	pub fn pending_confirmation(&self) -> &RecoveryReportEntry {
		&self.pending_confirmation
	}

	fn push_pending_confirmation<G>(&mut self, vtxo: &Vtxo<G>) {
		let id = vtxo.id();
		self.clear_failed(id);
		self.foreign.remove(id);
		self.recovered.remove(id);
		self.not_found.remove(id);
		self.pending_confirmation.insert(id, Some(vtxo.amount()));
	}

	pub fn push_recovered<G>(&mut self, vtxo: &Vtxo<G>) {
		self.clear_failed(vtxo.id());
		self.foreign.remove(vtxo.id());
		self.recovered.insert(vtxo.id(), Some(vtxo.amount()));
	}

	pub fn skipped(&self) -> &RecoveryReportEntry {
		&self.skipped
	}

	pub fn push_skipped<G>(&mut self, vtxo: &Vtxo<G>) {
		self.clear_failed(vtxo.id());
		self.foreign.remove(vtxo.id());
		self.skipped.insert(vtxo.id(), Some(vtxo.amount()));
	}

	pub fn foreign(&self) -> &RecoveryReportEntry {
		&self.foreign
	}

	pub fn push_foreign<G>(&mut self, vtxo: &Vtxo<G>) {
		self.clear_failed(vtxo.id());
		self.foreign.insert(vtxo.id(), Some(vtxo.amount()));
	}

	pub fn failed(&self) -> &RecoveryReportEntry {
		&self.failed
	}

	/// A VTXO failed without a known body first learns its amount once a later
	/// attempt fetches the body.
	pub fn push_failed(&mut self, id: VtxoId, amount: Option<Amount>) {
		match amount {
			Some(amount) => { self.failed.0.insert(id, Some(amount)); },
			None => self.failed.insert(id, None),
		}
	}

	/// Report a failed attempt the server or the chain answered without
	/// deciding on the VTXO. After [`MAX_RECOVERY_ATTEMPTS`] of them the VTXO is
	/// abandoned instead.
	pub fn push_failed_attempt(&mut self, id: VtxoId, amount: Option<Amount>) {
		let attempts = self.attempts.entry(id).or_default();
		*attempts += 1;
		if *attempts < MAX_RECOVERY_ATTEMPTS {
			self.push_failed(id, amount);
			return;
		}
		let amount = amount.or(self.failed.0.get(&id).copied().flatten());
		self.clear_failed(id);
		self.abandoned.insert(id, amount);
	}

	pub fn abandoned(&self) -> &RecoveryReportEntry {
		&self.abandoned
	}

	fn clear_failed(&mut self, id: VtxoId) {
		self.failed.remove(id);
		self.attempts.remove(&id);
	}

	pub fn exited(&self) -> &RecoveryReportEntry {
		&self.exited
	}

	pub fn push_exited<G>(&mut self, vtxo: &Vtxo<G>) {
		self.clear_failed(vtxo.id());
		self.foreign.remove(vtxo.id());
		self.pending_confirmation.remove(vtxo.id());
		self.exited.insert(vtxo.id(), Some(vtxo.amount()));
	}

	pub fn not_found(&self) -> &RecoveryReportEntry {
		&self.not_found
	}

	pub fn push_not_found(&mut self, id: VtxoId) {
		self.clear_failed(id);
		self.not_found.insert(id, None);
	}

	/// Report a VTXO the wallet already holds by the state it is in.
	pub fn push_decided(&mut self, stored: &WalletVtxo) {
		let id = stored.vtxo.id();
		let amount = Some(stored.vtxo.amount());
		self.clear_failed(id);
		match stored.state {
			VtxoState::Spendable => self.recovered.insert(id, amount),
			VtxoState::Exited => self.exited.insert(id, amount),
			VtxoState::Locked { holder: Some(VtxoLockHolder::EpochRecovery) } => {
				self.push_pending_confirmation(&stored.vtxo);
			},
			VtxoState::Locked { .. } | VtxoState::Spent => self.skipped.insert(id, amount),
		}
	}
}

/// Outcome of the recovery scan on wallet open.
///
/// [`crate::OpenWalletArgs::on_recovery_finished`] is called exactly once per
/// successful open, with one of these. A caller never has to read meaning into
/// the callback staying silent: not running and failing are both stated.
#[derive(Debug)]
pub enum RecoveryStatus {
	/// No scan was attempted: the wallet already existed without a recovery in
	/// progress, or the caller set [`crate::OpenWalletArgs::skip_recovery`].
	NotRun,
	/// The recovery could not be started or its state could not be read back.
	/// Nothing is known about the mailbox's VTXOs, so funds may be missing.
	Failed(anyhow::Error),
	/// The recovery stopped before it was done, on an error or on VTXOs it could
	/// not decide on yet. The report holds what it decided so far; its failed
	/// VTXOs are kept locked. Every sync resumes the recovery from where it
	/// stopped, see [`Wallet::pending_recovery`].
	InProgress(RecoveryReport),
	/// The recovery is done: no VTXO is left failed. Check
	/// [`RecoveryReport::is_complete`]: a VTXO whose key is beyond the gap limit
	/// can still be unaccounted for.
	Completed(RecoveryReport),
}

/// One page of a mailbox read for recovery.
pub(crate) struct RecoveryPage {
	/// Every VTXO the page references, with its body when the message carried
	/// one. Each id appears once.
	pub(crate) candidates: Vec<(VtxoId, Option<Vtxo<Full>>)>,
	/// The checkpoint to read the next page from.
	pub(crate) checkpoint: u64,
	/// Whether the mailbox has messages past this page.
	pub(crate) have_more: bool,
}

/// Read the page of a mailbox that follows `checkpoint` and collect every
/// VTXO its messages reference.
///
/// The paging cursor is never stored as the mailbox checkpoint: the server
/// allocates checkpoints globally across all mailboxes, so storing it would
/// make the next regular sync skip unrelated events. The regular sync still
/// processes every message from its own stored checkpoint afterwards.
pub(crate) async fn read_recovery_page(
	srv: &mut ServerConnection,
	auth: &MailboxAuthorization,
	checkpoint: u64,
	report: &mut RecoveryReport,
) -> anyhow::Result<RecoveryPage> {
	let req = protos::mailbox_server::MailboxRequest {
		mailbox_id: auth.mailbox().serialize(),
		authorization: Some(auth.serialize()),
		checkpoint,
	};
	let resp = srv.mailbox_client.read_mailbox(req).await
		.context("error reading the mailbox for recovery")?.into_inner();

	debug!("Mailbox returned {} messages for recovery after checkpoint {checkpoint}",
		resp.messages.len());

	report.has_activity |= !resp.messages.is_empty();
	let mut next_checkpoint = checkpoint;
	let mut seen = HashSet::new();
	let mut candidates = Vec::new();
	for msg in &resp.messages {
		next_checkpoint = next_checkpoint.max(msg.checkpoint);

		// A message references its vtxos either by id or by full body.
		match &msg.message {
			Some(Message::RecoveryVtxoIds(m)) => {
				for raw in &m.vtxo_ids {
					let Ok(id) = VtxoId::from_bytes(raw.clone()) else {
						report.note_malformed();
						warn!("Ignoring undecodable recovery vtxo id");
						continue;
					};
					if seen.insert(id) {
						candidates.push((id, None));
					}
				}
			},
			Some(Message::Arkoor(m)) => {
				for raw in &m.vtxos {
					let Ok(vtxo) = Vtxo::<Full>::from_bytes(raw.clone()) else {
						report.note_malformed();
						warn!("Ignoring undecodable arkoor vtxo");
						continue;
					};
					if seen.insert(vtxo.id()) {
						candidates.push((vtxo.id(), Some(vtxo)));
					}
				}
			},
			Some(Message::RoundParticipationCompleted(_)) |
			Some(Message::IncomingLightningPayment(_)) |
			Some(Message::LightningSendFinished(_)) |
			Some(Message::BoardVtxoCreated(_)) => {},
			None => {
				report.note_malformed();
				warn!("Mailbox returned a message with no content");
			},
		}
	}

	anyhow::ensure!(!resp.have_more || next_checkpoint > checkpoint,
		"mailbox recovery pagination did not advance at checkpoint {checkpoint}");
	Ok(RecoveryPage { candidates, checkpoint: next_checkpoint, have_more: resp.have_more })
}

impl Wallet {
	/// Fetch the full [`Vtxo<Full>`] for `id` from the server.
	///
	/// The recovery mailbox only stores ids, so we ask the server for the full
	/// VTXO data. The result is untrusted until validated by the caller.
	pub(crate) async fn fetch_vtxo(&self, id: VtxoId) -> anyhow::Result<Vtxo<Full>> {
		let (srv, _) = self.require_server().await?;
		self.fetch_vtxo_using(id, srv).await
	}

	async fn fetch_vtxo_using(
		&self,
		id: VtxoId,
		mut srv: ServerConnection,
	) -> anyhow::Result<Vtxo<Full>> {
		let resp = srv
			.client
			.get_vtxo(protos::GetVtxoRequest {
				vtxo_id: id.to_bytes().to_vec(),
			})
			.await
			.with_context(|| format!("error fetching vtxo {id} from server"))?
			.into_inner();

		let vtxo = Vtxo::<Full>::deserialize(&resp.vtxo)
			.with_context(|| format!("server returned an undecodable vtxo for {id}"))?;
		anyhow::ensure!(vtxo.id() == id, "server returned another VTXO for {id}");
		Ok(vtxo)
	}

	/// Fetch the full [`Vtxo<Full>`] of every id in `ids` from the server, in
	/// batches of [`MAX_NB_VTXO_IDS`].
	///
	/// The recovery mailbox only stores ids, so we ask the server for the full
	/// VTXO data. The result is untrusted until validated by the caller.
	///
	/// Returns the fetched VTXOs, the ids the server does not know, and the ids
	/// whose batch the server answered. An id whose batch request failed is in
	/// none of them. Only a server that cannot be reached is an error.
	pub(crate) async fn fetch_vtxos(
		&self,
		ids: &[VtxoId],
	) -> anyhow::Result<(HashMap<VtxoId, Vtxo<Full>>, HashSet<VtxoId>, HashSet<VtxoId>)> {
		if ids.is_empty() {
			return Ok((HashMap::new(), HashSet::new(), HashSet::new()));
		}
		let (srv, _) = self.require_server().await?;
		self.fetch_vtxos_using(ids, srv).await
	}

	async fn fetch_vtxos_using(
		&self,
		ids: &[VtxoId],
		mut srv: ServerConnection,
	) -> anyhow::Result<(HashMap<VtxoId, Vtxo<Full>>, HashSet<VtxoId>, HashSet<VtxoId>)> {
		let mut ret = HashMap::with_capacity(ids.len());
		let mut missing = HashSet::new();
		let mut answered = HashSet::new();
		for chunk in ids.chunks(MAX_NB_VTXO_IDS) {
			let wanted = chunk.iter().copied().collect::<HashSet<_>>();
			let req = protos::GetVtxosByIdsRequest {
				vtxo_ids: chunk.iter().map(|id| id.to_bytes().to_vec()).collect(),
			};
			let resp = match srv.client.get_vtxos_by_ids(req).await {
				Ok(resp) => resp.into_inner(),
				Err(e) if e.code() == server_rpc::tonic::Code::Unimplemented => {
					// Supported 0.7 servers expose only the unary API. Keep requests
					// bounded by this chunk and preserve typed absence vs failure.
					for &id in chunk {
						match self.fetch_vtxo_using(id, srv.clone()).await {
							Ok(vtxo) => {
								ret.insert(id, vtxo);
								answered.insert(id);
							}
							Err(error)
								if error
									.downcast_ref::<server_rpc::tonic::Status>()
									.is_some_and(|status| {
										status.code() == server_rpc::tonic::Code::NotFound
									}) =>
							{
								missing.insert(id);
								answered.insert(id);
							}
							Err(error) => {
								// A body received but rejected locally is an answered
								// attempt. An RPC failure gives no evidence about the ID.
								if error.downcast_ref::<server_rpc::tonic::Status>().is_none() {
									answered.insert(id);
								}
								warn!("Could not fetch recovery vtxo {id}: {error:#}");
							},
						}
					}
					continue;
				}
				Err(e) => {
					warn!("Could not fetch {} recovery vtxos from server: {:#}", chunk.len(), e);
					continue;
				},
			};
			answered.extend(chunk.iter().copied());

			for raw in &resp.missing_vtxo_ids {
				match VtxoId::from_bytes(raw) {
					Ok(id) if wanted.contains(&id) => {
						warn!("Could not fetch recovery vtxo {id}: unknown to the server");
						missing.insert(id);
					},
					Ok(id) => warn!("Server reported an unrequested missing VTXO {id}"),
					Err(_) => warn!("Server reported an undecodable missing vtxo id: {raw:?}"),
				}
			}

			// Unknown ids are left out of the response, so the position of a
			// body says nothing about which id it answers.
			for raw in &resp.vtxos {
				let vtxo = match Vtxo::<Full>::deserialize(raw) {
					Ok(vtxo) => vtxo,
					Err(e) => {
						warn!("Server returned an undecodable recovery vtxo: {:#}", e);
						continue;
					},
				};
				if !wanted.contains(&vtxo.id()) {
					warn!("Server returned recovery vtxo {} that was not requested", vtxo.id());
					continue;
				}
				ret.insert(vtxo.id(), vtxo);
			}
		}

		Ok((ret, missing, answered))
	}

	/// Record an observed exit. A fresh recovery needs the VTXO's own leaf.
	/// An already approved exit may resume from evidence on its exit chain.
	async fn check_vtxo_onchain_status(
		&self,
		report: &mut RecoveryReport,
		vtxo: &Vtxo<Full>,
		whole_exit_chain: bool,
	) -> anyhow::Result<bool> {
		let proved = if whole_exit_chain {
			self.exit_chain_evidence(vtxo).await? != ExitChainEvidence::None
		} else {
			matches!(
				self.inner.chain.tx_status(vtxo.point().txid).await?,
				bitcoin_ext::TxStatus::Confirmed(_) | bitcoin_ext::TxStatus::Mempool
			)
		};
		if !proved {
			return Ok(false);
		}
		self.record_recovered_exit(report, vtxo).await?;
		Ok(true)
	}

    pub(crate) async fn exit_chain_evidence(&self, vtxo: &Vtxo<Full>) -> anyhow::Result<ExitChainEvidence> {
        match self.inner.chain.tx_status(vtxo.point().txid).await? {
            bitcoin_ext::TxStatus::Confirmed(_) | bitcoin_ext::TxStatus::Mempool => return Ok(ExitChainEvidence::OwnLeaf),
            bitcoin_ext::TxStatus::NotFound => {},
        }
        let mut unavailable=None;
        let ancestors=vtxo.transactions().map(|item|item.tx.compute_txid()).filter(|txid|*txid!=vtxo.point().txid).collect::<Vec<_>>();
        for txid in ancestors {
            match self.inner.chain.tx_status(txid).await {
                Ok(bitcoin_ext::TxStatus::Confirmed(_) | bitcoin_ext::TxStatus::Mempool) => return Ok(ExitChainEvidence::AncestorOnly),
                Ok(bitcoin_ext::TxStatus::NotFound) => {},
                Err(error) => {unavailable.get_or_insert(error);},
            }
        }
        unavailable.map_or(Ok(ExitChainEvidence::None),Err)
    }

    /// A conservative recovery hold becomes an exit candidate only through the
    /// existing explicit Force Exit preview/start owner, never payment adoption.
    pub(crate) async fn recovery_held_exit_candidate(&self, id:VtxoId) -> anyhow::Result<bool> {
        let body=self.get_full_vtxo(id).await?;
        let Some(user_pubkey) = body.user_pubkey() else { return Ok(false); };
        let Some((_, keypair)) = self.pubkey_keypair(&user_pubkey).await? else { return Ok(false); };
        if keypair.public_key() != user_pubkey || self.properties().await?.server_pubkey != Some(body.server_pubkey()) {
            return Ok(false);
        }
        self.validate_vtxo(&body).await?;
        if self.exit_chain_evidence(&body).await?!=ExitChainEvidence::AncestorOnly {return Ok(false);}
        let endpoint=self.recovery_endpoint().await?;
        Ok(self.fetch_vtxo_spend_state_using(id,&keypair,endpoint.connection).await?==VtxoSpendState::Spendable)
    }

    async fn record_recovered_exit(&self, report: &mut RecoveryReport, vtxo: &Vtxo<Full>) -> anyhow::Result<()> {
		self.checkpoint_recovered_exit(vtxo.id()).await?;
		self.store_vtxos([vtxo], &VtxoState::Exited).await?;
		self.mark_vtxos_as_exited(&[vtxo.id()]).await?;
		self.exit_mgr()
			.start_exit_for_vtxos_including_non_standard(&[vtxo.to_bare()])
			.await?;
		report.push_exited(vtxo);
		Ok(())
	}

	/// Stage a set of recovery candidates: fetch the bodies the mailbox did not
	/// carry, check we own them, and store the owned ones locked by `holder` until
	/// [`Wallet::settle_recovery_vtxos`] decides on them.
	///
	/// A candidate's body is given when the mailbox message carried one;
	/// otherwise it is fetched from the server. A body the mailbox carried is
	/// validated before it is stored: an invalid one is dropped and reported
	/// skipped.
	///
	/// A candidate already stored locked by `holder` was staged by an earlier
	/// attempt, so its stored body is used. A candidate the wallet holds in any
	/// other state was decided before, and is only reported.
	///
	/// Returns every staged VTXO with its keypair. Each one is reported failed
	/// until it is settled.
	pub(crate) async fn stage_recovery_candidates(
		&self,
		report: &mut RecoveryReport,
		candidates: Vec<(VtxoId, Option<Vtxo<Full>>)>,
		gap_limit: u32,
		holder: &Option<VtxoLockHolder>,
	) -> anyhow::Result<Vec<(Vtxo<Full>, Keypair)>> {
		// A repeated id finds its fetched body already taken and would be
		// reported failed.
		let mut seen = HashSet::new();
		let candidates = candidates.into_iter()
			.filter(|(id, _)| seen.insert(*id))
			.collect::<Vec<_>>();

		let staged_state = VtxoState::Locked { holder: holder.clone() };
		let mut staged_ids = Vec::new();
		let mut unknown = Vec::new();
		for (id, vtxo) in candidates {
			match self.inner.db.get_wallet_vtxo(id).await? {
				Some(stored) if stored.state == staged_state => staged_ids.push(id),
				Some(stored) => report.push_decided(&stored),
				None => unknown.push((id, vtxo)),
			}
		}

		// A body the mailbox carried is only as good as its relay, so it is
		// checked before it is stored. A body the server gives is checked once
		// the server reports it spendable.
		let mut checked = Vec::with_capacity(unknown.len());
		for (id, vtxo) in unknown {
			if let Some(vtxo) = &vtxo {
				if let Err(VtxoValidationError::Invalid(e)) = self.validate_vtxo(vtxo).await {
					warn!("Recovery vtxo {id} from the mailbox is invalid, skipping: {e}");
					report.push_skipped(vtxo);
					continue;
				}
			}
			checked.push((id, vtxo));
		}
		let unknown = checked;

		let to_fetch = unknown.iter()
			.filter(|(_, vtxo)| vtxo.is_none())
			.map(|(id, _)| *id)
			.collect::<Vec<_>>();
		let (mut fetched, missing, answered) = self.fetch_vtxos(&to_fetch).await?;

		let mut new = Vec::with_capacity(unknown.len());
		for (id, vtxo) in unknown {
			// The fetch logged why the body is missing.
			match vtxo.or_else(|| fetched.remove(&id)) {
				Some(vtxo) => new.push(vtxo),
				None if missing.contains(&id) => report.push_not_found(id),
				None if answered.contains(&id) => report.push_failed_attempt(id, None),
				None => report.push_failed(id, None),
			}
		}

		// One key scan for the whole batch. [`Wallet::find_vtxo_keypairs`] widens
		// its window on every match, so later keys of the batch are found however
		// the candidates are ordered. The keys of staged VTXOs are on record.
		let staged = self.get_full_vtxos(&staged_ids).await?;
		let pubkeys = staged.iter().chain(&new).filter_map(|v| v.user_pubkey()).collect::<Vec<_>>();
		let keypairs = self.find_vtxo_keypairs(pubkeys, gap_limit).await?;

		let mut owned = Vec::with_capacity(new.len());
		for vtxo in new {
			match vtxo.user_pubkey().and_then(|pk| keypairs.get(&pk)) {
				Some(_) => owned.push(vtxo),
				None => report.push_foreign(&vtxo),
			}
		}

		// The locked row keeps the VTXO out of the spendable set until the server
		// has spoken, and lets a later attempt pick it up without asking the
		// mailbox again.
		if !owned.is_empty() {
			// Some backends overwrite a row on store, so a VTXO an arkoor receive
			// stored since the check above is left as it is. The receive takes the
			// same lock around its own check and store.
			let _mailbox = self.inner.lock_manager.lock(
				MAILBOX_PROCESSING_LOCK_KEY, MAILBOX_PROCESSING_LOCK_TIMEOUT,
			).await.context("failed to acquire mailbox processing lock")?;
			let mut unstored = Vec::with_capacity(owned.len());
			for vtxo in owned {
				match self.inner.db.get_wallet_vtxo(vtxo.id()).await? {
					Some(stored) => report.push_decided(&stored),
					None => unstored.push(vtxo),
				}
			}
			owned = unstored;
			if !owned.is_empty() {
				self.store_vtxos(owned.iter(), &staged_state).await?;
			}
		}

		let mut ret = Vec::with_capacity(staged.len() + owned.len());
		for vtxo in staged.into_iter().chain(owned) {
			let Some(keypair) = vtxo.user_pubkey().and_then(|k| keypairs.get(&k)) else {
				warn!("Staged recovery vtxo {} has no key on record", vtxo.id());
				report.push_failed_attempt(vtxo.id(), Some(vtxo.amount()));
				continue;
			};
			report.push_failed(vtxo.id(), Some(vtxo.amount()));
			ret.push((vtxo, *keypair));
		}
		Ok(ret)
	}

	/// Ask the server for the status of staged recovery VTXOs and move each one
	/// out of its lock accordingly, see [`Wallet::store_recovered_vtxos`].
	///
	/// A VTXO without an answer, or whose validation fails on the chain, stays
	/// locked and reported failed: it may well be spent, so it must not be offered
	/// as an input. One the server or the chain answered for is abandoned after
	/// [`MAX_RECOVERY_ATTEMPTS`] such failures. An invalid VTXO is dropped and
	/// reported skipped.
	pub(crate) async fn settle_recovery_vtxos(
		&self,
		report: &mut RecoveryReport,
		staged: Vec<(Vtxo<Full>, Keypair)>,
		holder: &Option<VtxoLockHolder>,
	) -> anyhow::Result<()> {
		// The server is the authority on whether a vtxo was spent elsewhere,
		// and recovery has nothing else to go on.
		let queries = staged.iter().map(|(vtxo, keypair)| (vtxo.id(), keypair)).collect::<Vec<_>>();
		let (states, answered) = self.fetch_vtxo_spend_states(&queries).await?;

		// A VTXO whose batch got no answer stays staged, and the attempt doesn't
		// count against its budget.
		let mut vtxos = Vec::with_capacity(staged.len());
		for (vtxo, _) in staged {
			if !answered.contains(&vtxo.id()) {
				report.push_failed(vtxo.id(), Some(vtxo.amount()));
				continue;
			}
			// The fetch logged why an answer is missing.
			let adoption = match states.get(&vtxo.id()) {
				Some(state) => ServerStatusAdoption::from_spend_state(*state),
				None => Err(anyhow::anyhow!("no usable answer from the server")),
			};
			vtxos.push((vtxo, adoption));
		}
		self.store_recovered_vtxos(report, vtxos, holder).await
	}

	/// Store owned VTXOs in the state the server reported for them.
	///
	/// The server's word on the spend state is final, so it is taken before any
	/// chain lookup: a VTXO it reports spent is stored spent as is, and only a
	/// VTXO it reports spendable is validated and checked for an exit. Rows are
	/// written once per state, not once per VTXO, and move a VTXO staged locked by
	/// `holder` to that state. An error leaves every VTXO not yet stored in
	/// its state as it was.
	pub(crate) async fn store_recovered_vtxos(
		&self,
		report: &mut RecoveryReport,
		vtxos: Vec<(Vtxo<Full>, anyhow::Result<ServerStatusAdoption>)>,
		holder: &Option<VtxoLockHolder>,
	) -> anyhow::Result<()> {
		self.store_recovery_states(report, vtxos, RecoveryOrigin::Checkpoint(holder)).await
	}

	async fn store_recovery_states(
		&self,
		report: &mut RecoveryReport,
		vtxos: Vec<(Vtxo<Full>, anyhow::Result<ServerStatusAdoption>)>,
		origin: RecoveryOrigin<'_>,
	) -> anyhow::Result<()> {
		let (holder, epoch, release_quarantine) = match origin {
			RecoveryOrigin::Checkpoint(holder) => (holder, false, false),
			RecoveryOrigin::Epoch { release_quarantine } => (&None, true, release_quarantine),
		};
		let mut spendable = Vec::new();
		let mut spent = Vec::new();
		let mut unclaimed = Vec::new();
		let mut locked = Vec::new();
		for (vtxo, adoption) in vtxos {
			let id = vtxo.id();
			match adoption {
				Ok(ServerStatusAdoption::Spendable) => spendable.push(vtxo),
				Ok(ServerStatusAdoption::Spent) => spent.push(vtxo),
				Ok(ServerStatusAdoption::InFlight(VtxoSpendState::Unclaimed))
					if vtxo.unlock_hash().is_some() => unclaimed.push(vtxo),
				// Finishing the flow the VTXO is stuck in is what decides where it
				// belongs, so nothing is kept. Arkoor mailbox messages only carry
				// final Pubkey-policy VTXOs, so the replay cannot bring an in-flight
				// one back.
				Ok(ServerStatusAdoption::InFlight(state)) => {
					debug!("Recovery vtxo {id} not spendable ({state:?}), skipping");
					self.inner.db.remove_vtxo(id).await
						.context("Failed to drop in-flight recovery vtxo")?;
					report.push_skipped(&vtxo);
				},
				Err(e) => {
					warn!("Could not get status for recovery vtxo {id}: {:#}", e);
					locked.push(vtxo);
				},
			}
		}

		// The spent row is what stops a later mailbox replay from storing the
		// vtxo as spendable again. A staged row, or one from an earlier, failed
		// attempt, is forced along.
		if !spent.is_empty() {
			self.store_vtxos(spent.iter(), &VtxoState::Spent).await?;
			self.mark_vtxos_as_spent(spent.iter().map(|v| v.id())).await?;
			for vtxo in &spent {
				debug!("Recovery vtxo {} already spent, skipping", vtxo.id());
				report.push_skipped(vtxo);
			}
		}

		// An unclaimed output of a delegated round participation lacks its
		// unlock preimage, so it can't validate yet. The participation is
		// rebuilt instead, and the round sync claims the output. Its staged row
		// is dropped so that releasing the lock can't make it spendable.
		for vtxo in unclaimed {
			let id = vtxo.id();
			let unlock_hash = vtxo.unlock_hash().expect("checked above");
			match self.recover_delegated_participation(unlock_hash).await {
				Ok(()) => {
					if epoch {
						let pending = self
							.pending_round_states()
							.await?
							.iter()
							.any(|state| state.state().unlock_hash() == Some(unlock_hash));
						let completed = self.inner.db.get_wallet_vtxo(id).await?.is_some_and(|v| {
							matches!(
								v.state,
								VtxoState::Spendable | VtxoState::Spent | VtxoState::Exited
							)
						});
						if !pending && !completed {
							self.store_vtxos([&vtxo], &VtxoState::Locked { holder: None })
								.await?;
							report.push_failed(id, Some(vtxo.amount()));
							continue;
						}
					}
					debug!("Recovery vtxo {id} is an unclaimed round output, left to the round sync");
					if !epoch {
						self.inner.db.remove_vtxo(id).await
							.context("Failed to drop unclaimed recovery vtxo")?;
					}
					report.push_skipped(&vtxo);
				},
				Err(e) => {
					warn!("Could not recover the round participation of vtxo {id}: {:#}", e);
					if epoch {
						report.push_failed(id, Some(vtxo.amount()));
					} else {
						report.push_failed_attempt(id, Some(vtxo.amount()));
					}
				},
			}
		}

		// Only a vtxo the server lets us spend is worth the chain lookups.
		let mut recovered = Vec::with_capacity(spendable.len());
		for vtxo in spendable {
			match self.validate_vtxo(&vtxo).await {
				Ok(()) => {},
				Err(error) if epoch => {
					warn!("Could not validate epoch recovery VTXO {}: {error:#}", vtxo.id());
					report.push_failed(vtxo.id(), Some(vtxo.amount()));
					continue;
				},
				// An invalid body stays invalid, so it is a decision: the staged row
				// is dropped so that releasing the lock can't make it spendable.
				Err(VtxoValidationError::Invalid(e)) => {
					warn!("Recovery VTXO {} is invalid, skipping: {}", vtxo.id(), e);
					self.inner.db.remove_vtxo(vtxo.id()).await
						.context("Failed to drop invalid recovery VTXO")?;
					report.push_skipped(&vtxo);
					continue;
				},
				// A chain error or an anchor not yet visible is a non-decision, so
				// it is a failure, not a clean skip. Only an anchor the chain
				// answered for counts against the budget.
				Err(VtxoValidationError::Chain(e)) => {
					warn!("Could not validate recovery VTXO {}: {:#}", vtxo.id(), e);
					report.push_failed(vtxo.id(), Some(vtxo.amount()));
					continue;
				},
				Err(e) => {
					warn!("Could not validate recovery VTXO {}: {:#}", vtxo.id(), e);
					report.push_failed_attempt(vtxo.id(), Some(vtxo.amount()));
					continue;
				},
			}
			match self.check_vtxo_onchain_status(report, &vtxo, false).await {
				Ok(true) => continue,
				Ok(false) => recovered.push(vtxo),
				Err(error) => {
					warn!("Could not decide recovery VTXO {} exit status: {error:#}", vtxo.id());
					report.push_failed(vtxo.id(), Some(vtxo.amount()));
					self.store_vtxos([&vtxo], &VtxoState::Locked { holder: holder.clone() }).await?;
				},
			}
		}
		// NB we don't use store_spendable_vtxos to avoid posting the vtxos again
		if !recovered.is_empty() {
			self.store_vtxos(recovered.iter(), &VtxoState::Spendable).await?;
			// Some backends keep the state of a row that exists on store, so the
			// staged lock is released here.
			self.unlock_vtxos(recovered.iter(), holder.clone()).await?;
			if release_quarantine {
				self.unlock_vtxos(recovered.iter(), Some(VtxoLockHolder::EpochRecovery)).await?;
			}
			for vtxo in &recovered {
				debug!("Recovered spendable vtxo {} ({})", vtxo.id(), vtxo.amount());
				report.push_recovered(vtxo);
			}
		}

		// No usable answer is a non-decision, so it's retried rather than taken
		// for a clean skip. The vtxo is kept locked: it may well be spent, so it
		// must not be offered as an input, and no row at all would let a mailbox
		// replay store it spendable without ever asking the server. The body is
		// not validated here; the retry that gets its status does that before
		// the vtxo can become spendable.
		if !locked.is_empty() {
			warn!("Could not get the status of {} recovery vtxos, keeping them locked until \
				it is known", locked.len());
			self.store_vtxos(locked.iter(), &VtxoState::Locked { holder: holder.clone() }).await?;
			for vtxo in &locked {
				if epoch {
					report.push_failed(vtxo.id(), Some(vtxo.amount()));
				} else {
					report.push_failed_attempt(vtxo.id(), Some(vtxo.amount()));
				}
			}
		}

		Ok(())
	}

	/// Recover a set of VTXOs: stage them, then settle them.
	///
	/// See [`Wallet::stage_recovery_candidates`] and
	/// [`Wallet::settle_recovery_vtxos`].
	pub(crate) async fn recover_candidates(
		&self,
		report: &mut RecoveryReport,
		candidates: Vec<(VtxoId, Option<Vtxo<Full>>)>,
		gap_limit: u32,
		holder: &Option<VtxoLockHolder>,
	) -> anyhow::Result<()> {
		let staged = self.stage_recovery_candidates(report, candidates, gap_limit, holder).await?;
		self.settle_recovery_vtxos(report, staged, holder).await
	}

	/// The report of the last recovery that finished in this process, if it was
	/// not taken yet.
	fn take_finished_recovery(&self) -> Option<RecoveryReport> {
		self.inner.finished_recovery.lock().take()
	}

	/// Recover the given VTXOs into this wallet's spendable set.
	///
	/// `gap_limit` overrides [`crate::Config::vtxo_key_gap_limit`] for the key
	/// scan that decides which of `ids` this wallet owns.
	///
	/// A VTXO an earlier recovery left locked is tried again, whether that was
	/// a call of this method or a recovery from seed that gave up on it.
	///
	/// Fails while a recovery from seed is being driven: both work on the same
	/// locked VTXOs.
	pub async fn recover_vtxos(
		&self,
		ids: impl IntoIterator<Item = VtxoId>,
		gap_limit: Option<u32>,
	) -> anyhow::Result<RecoveryReport> {
		let _recovery = self.try_lock_action::<Recovery>(&RECOVERY_ACTION_ID.to_string()).await?
			.context("a recovery from seed is running, try again once it is done")?;

		let ids = ids.into_iter().collect::<Vec<_>>();
		let holder = Some(recovery_lock_holder());
		self.adopt_unheld_recovery_locks(&ids, &holder).await?;

		let mut report = RecoveryReport::default();
		let gap_limit = gap_limit.unwrap_or(self.inner.config.vtxo_key_gap_limit);
		let candidates = ids.into_iter().map(|id| (id, None)).collect();
		self.recover_candidates(&mut report, candidates, gap_limit, &holder).await?;
		Ok(report)
	}

	/// Move every VTXO of `ids` that is locked without a holder under `holder`.
	///
	/// Earlier versions kept a VTXO whose status the server did not give locked
	/// without a holder. Such a VTXO is retried like one staged by `holder`.
	async fn adopt_unheld_recovery_locks(
		&self,
		ids: &[VtxoId],
		holder: &Option<VtxoLockHolder>,
	) -> anyhow::Result<()> {
		let unheld = VtxoState::Locked { holder: None };
		let mut adopted = Vec::new();
		for id in ids {
			match self.inner.db.get_wallet_vtxo(*id).await? {
				Some(stored) if stored.state == unheld => adopted.push(*id),
				_ => {},
			}
		}
		if adopted.is_empty() {
			return Ok(());
		}
		debug!("Retrying {} recovery vtxos locked without a holder", adopted.len());
		self.set_vtxo_states(
			adopted, &VtxoState::Locked { holder: holder.clone() }, &[VtxoStateKind::Locked],
		).await.context("failed to take over recovery vtxos locked without a holder")
	}

	/// The recovery from seed in progress, if any.
	///
	/// Its report's failed VTXOs are the ones still missing: they are kept locked
	/// until the server gives their status.
	pub async fn pending_recovery(&self) -> anyhow::Result<Option<Recovery>> {
		Ok(self.inner.db.get_wallet_action_checkpoint(&RECOVERY_ACTION_ID.to_string()).await?
			.and_then(|cp| cp.into_recovery()))
	}

	/// Whether the recovery from seed in progress has yet to read the regular
	/// mailbox, where the wallet's received arkoor packages are.
	pub(crate) async fn recovery_reads_regular_mailbox(&self) -> anyhow::Result<bool> {
		Ok(matches!(
			self.pending_recovery().await?.map(|r| r.progress),
			Some(Progress::Xpub { .. } | Progress::Scanning { mailbox: RecoveryMailbox::Regular, .. }),
		))
	}

	/// Drive the recovery from seed in progress, if any, until it is done or
	/// parks again.
	///
	/// Does nothing while another drive of the recovery holds its lock.
	pub async fn sync_pending_recovery(&self) -> anyhow::Result<()> {
		// The checkpoint is read under the lock: one read before it could be
		// the state of a drive that has since moved on or finished, and
		// driving it would bring that recovery back.
		let id = RECOVERY_ACTION_ID.to_string();
		let Some(checkpoint) = self.try_lock_action::<Recovery>(&id).await? else {
			trace!("Recovery from seed is already being driven, skipping");
			return Ok(());
		};
		let Some(recovery) = checkpoint.get() else {
			return Ok(());
		};
		info!("Resuming recovery from seed ({} vtxos still missing)",
			recovery.report.failed().len());
		self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone).await
	}

	/// Rebuild the wallet's VTXO set from the server's xpub lookup, the
	/// seed-derived recovery mailbox and the arkoor messages in the regular
	/// mailbox.
	///
	/// The recovery is checkpointed before anything is read, then driven until it
	/// is done or parks. A recovery that is not done when this returns is resumed
	/// by every sync. A wallet runs at most one recovery: a recovery already in
	/// progress is driven instead of a new one.
	pub(crate) async fn start_recovery(&self) -> RecoveryStatus {
		let id = RECOVERY_ACTION_ID.to_string();
		let mut checkpoint = match self.try_lock_action::<Recovery>(&id).await {
			Ok(Some(checkpoint)) => checkpoint,
			Ok(None) => return RecoveryStatus::Failed(
				anyhow::anyhow!("a recovery from seed is already running"),
			),
			Err(e) => return RecoveryStatus::Failed(e),
		};

		if checkpoint.get().is_some() {
			warn!("A recovery from seed is already in progress, resuming it");
		} else {
			let recovery = Recovery::new(self.inner.config.vtxo_key_gap_limit);
			// An arkoor receive stores its package before the recovery exists, or
			// sees the recovery and leaves the package to it.
			let _mailbox = match self.inner.lock_manager.lock(
				MAILBOX_PROCESSING_LOCK_KEY, MAILBOX_PROCESSING_LOCK_TIMEOUT,
			).await {
				Ok(guard) => guard,
				Err(e) => return RecoveryStatus::Failed(
					e.context("failed to acquire mailbox processing lock"),
				),
			};
			if let Err(e) = checkpoint.create(self, recovery).await {
				return RecoveryStatus::Failed(e);
			}
		}

		let drive = self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone);
		if let Err(e) = drive.await {
			warn!("Recovery from seed stopped before it was done; it resumes on the next \
				sync: {:#}", e);
		}

		match self.pending_recovery().await {
			Ok(Some(recovery)) => RecoveryStatus::InProgress(recovery.report),
			Ok(None) => RecoveryStatus::Completed(self.take_finished_recovery().unwrap_or_default()),
			Err(e) => RecoveryStatus::Failed(e),
		}
	}
	/// Page a mailbox from checkpoint 0 and recover every VTXO it references.
	///
	/// Ids already in `seen` are skipped, so a VTXO both mailboxes know about is
	/// handled once.
	///
	/// The paging cursor is never persisted: the server allocates checkpoints
	/// globally across all mailboxes, so storing it would make the next regular
	/// sync skip unrelated events. The regular sync still processes every message
	/// from its own stored checkpoint afterwards.
	async fn scan_mailbox_for_recovery(
		&self,
		report: &mut RecoveryReport,
		scope: &mut RecoveryScope<'_>,
		keypair: &Keypair,
		gap_limit: u32,
		seen: &mut HashSet<VtxoId>,
	) -> anyhow::Result<()> {
		let mut srv = scope.endpoint.connection.clone();

		// Paging the whole mailbox should be done well within this window. The
		// server rejects an expired authorization, which also ends the scan of
		// a server that never stops serving pages.
		let expiry = jiff::Timestamp::now() + std::time::Duration::from_secs(10 * 60);
		let auth = MailboxAuthorization::new(keypair, expiry);
		let mut checkpoint = 0;
		loop {
			let page = read_recovery_page(&mut srv, &auth, checkpoint, report).await?;
			let candidates = page.candidates.into_iter().filter(|(id, _)| seen.insert(*id)).collect();
			self.recover_epoch_candidates(report, scope, candidates, gap_limit).await?;
			if !page.have_more {
				break;
			}
			checkpoint = page.checkpoint;
		}

		Ok(())
	}

	/// Recover a set of VTXOs: fetch the bodies the mailbox did not carry, check
	/// we own them, ask the server for their status, and store them in the
	/// matching state, see [Self::store_epoch_recovered_vtxos].
	///
	/// A candidate's body is given when the mailbox message carried one;
	/// otherwise it is fetched from the server.
	async fn recover_epoch_candidates(
		&self,
		report: &mut RecoveryReport,
		scope: &mut RecoveryScope<'_>,
		candidates: Vec<(VtxoId, Option<Vtxo<Full>>)>,
		gap_limit: u32,
	) -> anyhow::Result<()> {
		// A repeated id finds its fetched body already taken and would be
		// reported failed.
		let mut seen = HashSet::new();
		let candidates = candidates
			.into_iter()
			.filter(|(id, _)| !report.pending_confirmation.contains(*id) && seen.insert(*id))
			.collect::<Vec<_>>();

		let to_fetch = candidates
			.iter()
			.filter(|(_, vtxo)| vtxo.is_none())
			.map(|(id, _)| *id)
			.collect::<Vec<_>>();
		let (mut fetched, missing, _) = self
			.fetch_vtxos_using(&to_fetch, scope.endpoint.connection.clone())
			.await?;

		let mut vtxos = Vec::with_capacity(candidates.len());
		for (id, vtxo) in candidates {
			// The fetch logged why the body is missing.
			match vtxo.or_else(|| fetched.remove(&id)) {
				Some(vtxo) => vtxos.push(vtxo),
				None if missing.contains(&id) => report.push_not_found(id),
				None => report.push_failed(id, None),
			}
		}

		// One key scan for the whole batch. [`Wallet::find_vtxo_keypairs`] widens
		// its window on every match, so later keys of the batch are found however
		// the candidates are ordered.
		let pubkeys = vtxos.iter().filter_map(|v| v.user_pubkey()).collect::<Vec<_>>();
		let keypairs = self.find_vtxo_keypairs(pubkeys, gap_limit).await?;
		let mut owned = Vec::with_capacity(vtxos.len());
		for vtxo in vtxos {
			match vtxo.user_pubkey().and_then(|key| keypairs.get(&key)) {
				Some(keypair) => owned.push((vtxo, *keypair)),
				None => {
					self.store_vtxos([&vtxo], &VtxoState::Locked { holder: None })
						.await?;
					report.push_foreign(&vtxo);
				}
			}
		}

		// Fetch remote state, then verify its authority before adopting it.
		let queries = owned
			.iter()
			.filter(|(vtxo, _)| {
				!scope.pending_confirmation.contains(&vtxo.id()) || scope.accepts_terminal_status(vtxo)
			})
			.map(|(vtxo, keypair)| (vtxo.id(), keypair))
			.collect::<Vec<_>>();
		let (states, _) = self
			.fetch_vtxo_spend_states_using(&queries, scope.endpoint.connection.clone())
			.await?;

		let vtxos = owned
			.into_iter()
			.map(|(vtxo, _)| {
				// The fetch logged why an answer is missing.
				let adoption = match states.get(&vtxo.id()) {
					Some(state) => ServerStatusAdoption::from_spend_state(*state),
					None => Err(anyhow::anyhow!("no answer from the server")),
				};
				(vtxo, adoption)
			})
			.collect();
		self.store_epoch_recovered_vtxos(report, scope, vtxos).await
	}

	/// Verify epoch ownership and exit evidence before adopting remote state.
	async fn store_epoch_recovered_vtxos(
		&self,
		report: &mut RecoveryReport,
		scope: &mut RecoveryScope<'_>,
		vtxos: Vec<(Vtxo<Full>, anyhow::Result<ServerStatusAdoption>)>,
	) -> anyhow::Result<()> {
		let mut verified = Vec::new();
		for (vtxo, adoption) in vtxos {
			report.has_activity = true;
			if scope.recover_round(
				&vtxo,
				matches!(
					&adoption,
					Ok(ServerStatusAdoption::InFlight(VtxoSpendState::Unclaimed))
				),
			) {
				verified.push((vtxo, adoption));
				continue;
			}
			if self.validate_vtxo(&vtxo).await.is_err() {
				self.store_vtxos([&vtxo], &VtxoState::Locked { holder: None })
					.await?;
				report.push_failed(vtxo.id(), Some(vtxo.amount()));
				continue;
			}
			scope.verified_keys.insert(vtxo.server_pubkey());
			if scope.pinned.is_some_and(|key| key != vtxo.server_pubkey()) {
				self.store_vtxos([&vtxo], &VtxoState::Locked { holder: None })
					.await?;
				report.push_failed(vtxo.id(), Some(vtxo.amount()));
				continue;
			}
			let id = vtxo.id();
			let trusted = scope.accepts_terminal_status(&vtxo);
			let pending = !trusted && (scope.pending_confirmation.contains(&id)
				|| matches!(&adoption, Ok(ServerStatusAdoption::Spent | ServerStatusAdoption::InFlight(_))));
			if scope.mode == RecoveryMode::Inspect {
				if pending {
					self.quarantine_epoch_vtxo(report, scope, &vtxo).await?;
					continue;
				}
				self.store_vtxos([&vtxo], &VtxoState::Locked { holder: None }).await?;
				match adoption {
					Ok(ServerStatusAdoption::Spendable) => report.push_recovered(&vtxo),
					Ok(_) => report.push_skipped(&vtxo),
					Err(_) => report.push_failed(vtxo.id(), Some(vtxo.amount())),
				}
				continue;
			}
			if self.exit_mgr().has_recorded_exit(&[id]).await? {
				scope.deferred_spendable.remove(&id);
				self.record_recovered_exit(report, &vtxo).await?;
				continue;
			}
			let chain = self.exit_chain_evidence(&vtxo).await;
			if matches!(chain, Ok(ExitChainEvidence::OwnLeaf)) {
				scope.deferred_spendable.remove(&id);
				self.record_recovered_exit(report, &vtxo).await?;
				continue;
			}
			if pending {
				self.quarantine_epoch_vtxo(report, scope, &vtxo).await?;
				if !matches!(chain, Ok(ExitChainEvidence::None)) {
					report.push_failed(id, Some(vtxo.amount()));
				}
				continue;
			}
			if !matches!(chain, Ok(ExitChainEvidence::None)) {
				scope.deferred_spendable.remove(&id);
				self.store_vtxos([&vtxo], &VtxoState::Locked { holder: None }).await?;
				report.push_failed(id, Some(vtxo.amount()));
				continue;
			}
			if !trusted && matches!(adoption, Ok(ServerStatusAdoption::Spendable)) {
				self.store_vtxos([&vtxo], &VtxoState::Locked { holder: None }).await?;
				scope.deferred_spendable.insert(id);
				continue;
			}
			if adoption.is_err() && scope.deferred_spendable.contains(&id) {
				continue;
			}
			verified.push((vtxo, adoption));
		}
		if scope.verified_keys.len() > 1 {
			report.malformed = true;
		}
		if scope.mode == RecoveryMode::Inspect {
			return Ok(());
		}
		self.store_recovery_states(report, verified, RecoveryOrigin::Epoch { release_quarantine: true }).await
	}

	async fn quarantine_epoch_vtxo(
		&self,
		report: &mut RecoveryReport,
		scope: &mut RecoveryScope<'_>,
		vtxo: &Vtxo<Full>,
	) -> anyhow::Result<()> {
		let id = vtxo.id();
		let _mailbox = self.inner.lock_manager.lock(
			MAILBOX_PROCESSING_LOCK_KEY, MAILBOX_PROCESSING_LOCK_TIMEOUT,
		).await.context("failed to acquire mailbox processing lock")?;
		match self.inner.db.get_wallet_vtxo(id).await? {
			None => self.store_vtxos([vtxo], &VtxoState::EPOCH_RECOVERY_PENDING).await?,
			Some(stored) if stored.state == (VtxoState::Locked { holder: None }) => {
				// Upgrade a body staged by an earlier recovery. Never take an
				// operation's lock or override an existing decided state.
				self.set_vtxo_states([id], &VtxoState::EPOCH_RECOVERY_PENDING, &[VtxoStateKind::Locked]).await?;
			},
			Some(_) => {},
		}
		scope.pending_confirmation.insert(id);
		scope.deferred_spendable.remove(&id);
		report.push_pending_confirmation(vtxo);
		Ok(())
	}

	/// Ask the server for the VTXOs owned by the children of our VTXO xpub and
	/// recover each of them.
	///
	/// Unlike the mailbox scans this needs no backup posted by the old wallet
	/// and no gap limit: the server scans a fixed range of key indices per
	/// call, and we ask for the next range for as long as the server reports
	/// that more VTXOs may follow. Each VTXO comes with its body and spend
	/// state, so it needs no further request. Every index up to the highest
	/// one whose key matches its VTXO is stored as revealed, so the key lookups
	/// of later scans resolve from the database.
	///
	/// Returns `Ok(false)` when the server doesn't offer the rpc.
	async fn recover_from_xpub(
		&self,
		report: &mut RecoveryReport,
		scope: &mut RecoveryScope<'_>,
	) -> anyhow::Result<bool> {
		let mut srv = scope.endpoint.connection.clone();
		let ark_info = &scope.endpoint.info;
		let xpub = self.vtxo_xpub().encode().to_vec();

		let mut start_index = 0u32;
		let mut cursor_vtxo_id = None;
		loop {
			// Each request is signed anew, so a long scan never outlives its
			// authorization.
			let expiry = jiff::Timestamp::now() + std::time::Duration::from_secs(60);
			let auth = XpubRecoveryAuthorization::new(
				&self.inner.seed.vtxo,
				ark_info.server_pubkey,
				expiry,
			);
			let req = protos::RecoverVtxosByXpubRequest {
				xpub: xpub.clone(),
				start_index,
				authorization: auth.serialize(),
				cursor_vtxo_id: cursor_vtxo_id.clone(),
			};
			let resp = match srv.client.recover_vtxos_by_xpub(req).await {
				Ok(resp) => resp.into_inner(),
				Err(status) if status.code() == tonic::Code::Unimplemented => {
					info!(
						"Server doesn't support VTXO recovery by xpub: {}",
						status.message()
					);
					return Ok(false);
				}
				Err(e) => return Err(e).context("error recovering vtxos by xpub"),
			};
			debug!(
				"Server scanned {} xpub children from index {start_index} and returned {} vtxos",
				resp.nb_keys_scanned,
				resp.vtxos.len(),
			);

			report.has_activity |= !resp.vtxos.is_empty();
			let mut max_index = None;
			let mut vtxos = Vec::with_capacity(resp.vtxos.len());
			for entry in resp.vtxos {
				let vtxo = match Vtxo::<Full>::deserialize(&entry.vtxo) {
					Ok(vtxo) => vtxo,
					Err(e) => {
						return Err(e).context("undecodable VTXO in recovery xpub response");
					}
				};
				if report.seen(vtxo.id()) {
					continue;
				}

				// The index is only trusted once it derives the key of the VTXO.
				let index = entry.derivation_index;
				if index >= NB_NORMAL_CHILDREN
					|| Some(self.inner.seed.derive_vtxo_keypair(index).public_key()) != vtxo.user_pubkey()
				{
					warn!(
						"Recovery vtxo {} is not owned by key {index} of our xpub",
						vtxo.id()
					);
					self.store_vtxos([&vtxo], &VtxoState::Locked { holder: None })
						.await?;
					report.push_foreign(&vtxo);
					continue;
				}
				let delegated = scope
					.recover_round(&vtxo, entry.spend_state == VtxoSpendState::Unclaimed as i32);
				if !delegated && self.validate_vtxo(&vtxo).await.is_err()
				{
					self.store_vtxos([&vtxo], &VtxoState::Locked { holder: None })
						.await?;
					report.push_failed(vtxo.id(), Some(vtxo.amount()));
					continue;
				}
				if !delegated {
					max_index = max_index.max(Some(index));
				}

				let adoption = VtxoSpendState::try_from(entry.spend_state)
					.map_err(|_| {
						anyhow::anyhow!(
							"server returned unknown spend state {}; this wallet may need updating",
							entry.spend_state,
						)
					})
					.and_then(ServerStatusAdoption::from_spend_state);
				vtxos.push((vtxo, adoption));
			}

			// Keys are issued in sequence, so every index up to the highest one
			// in use is stored and new addresses continue past it.
			if let Some(max_index) = max_index {
				reveal_vtxo_keys_up_to(self, max_index)
					.await
					.context("failed to store recovered vtxo keys")?;
			}
			self.store_epoch_recovered_vtxos(report, scope, vtxos).await?;

			// A server that moved neither past a key nor within one would have
			// us ask for the same VTXOs forever.
			let end_index = start_index
				.checked_add(resp.nb_keys_scanned)
				.filter(|end| *end <= NB_NORMAL_CHILDREN)
				.context("recovery xpub index range overflow")?;
			let no_progress = end_index == start_index
				&& (resp.cursor_vtxo_id.is_none() || resp.cursor_vtxo_id == cursor_vtxo_id);
			if !resp.have_more {
				break;
			}
			anyhow::ensure!(
				!no_progress && end_index < NB_NORMAL_CHILDREN,
				"recovery xpub pagination did not advance"
			);
			start_index = end_index;
			cursor_vtxo_id = resp.cursor_vtxo_id;
		}
		Ok(true)
	}

	/// Complete only already-observed own exits after the embedding funding
	/// checkpoint survived a crash before the SDK exit record. This cannot
	/// initiate a fresh branch: ownership, full validation and this VTXO's own
	/// transaction in the mempool/chain are required again for every ID.
	pub async fn resume_recovered_exits(&self, ids: &[VtxoId]) -> anyhow::Result<()> {
		let (vtxos, _, _) = self.fetch_vtxos(ids).await?;
		let pubkeys = vtxos.values().filter_map(|v| v.user_pubkey()).collect::<Vec<_>>();
		let keys = self
			.find_vtxo_keypairs(pubkeys, self.inner.config.vtxo_key_gap_limit)
			.await?;
		let mut report = RecoveryReport::default();
		for id in ids {
			let vtxo = vtxos
				.get(id)
				.context("recorded recovered exit body unavailable")?;
			anyhow::ensure!(
				vtxo.user_pubkey().is_some_and(|key| keys.contains_key(&key)),
				"recorded recovered exit is not owned by this wallet"
			);
			self.validate_vtxo(vtxo).await?;
			anyhow::ensure!(
				self.check_vtxo_onchain_status(&mut report, vtxo, false)
					.await?,
				"recorded own exit is not currently proved on-chain"
			);
		}
		Ok(())
	}

	/// Start or resume checkpointed recovery from the wallet's configured server.
	pub async fn recover_from_seed(&self) -> anyhow::Result<RecoveryReport> {
		self.require_server().await?;
		match self.start_recovery().await {
			RecoveryStatus::Completed(report) => Ok(report),
			RecoveryStatus::InProgress(mut report) => {
				report.note_malformed();
				Ok(report)
			},
			RecoveryStatus::Failed(error) => Err(error),
			RecoveryStatus::NotRun => unreachable!("explicit recovery always runs"),
		}
	}

	pub async fn recovery_endpoint(&self) -> anyhow::Result<RecoveryEndpoint> {
		RecoveryEndpoint::connect(&self.inner.config, self.network().await?).await
	}

	/// Query and validate one epoch without adopting spendability or exits.
	/// Evidence is retained locked in the caller's isolated probe database.
	pub async fn inspect_seed_recovery(
		&self,
		endpoint: &RecoveryEndpoint,
	) -> anyhow::Result<EpochRecoveryProbe> {
		let network = self.network().await?;
		endpoint.ensure_wallet(self, network)?;
		let mut scope = RecoveryScope {
			endpoint,
			mode: RecoveryMode::Inspect,
			pinned: endpoint.expected_epoch_pin,
			verified_keys: HashSet::new(),
			pending_confirmation: self.pending_epoch_vtxo_ids(self.inner.db.as_ref()).await?,
			deferred_spendable: HashSet::new(),
		};
		let mut report = self
			.recover_seed_using(&mut scope)
			.await
			.unwrap_or_else(|error| {
				warn!("Epoch recovery remote scan incomplete; retaining local evidence: {error:#}");
				RecoveryReport {
					malformed: true,
					..Default::default()
				}
			});
		self.replay_recovery_evidence(self.inner.db.as_ref(), &mut scope, &mut report)
			.await?;
		Ok(EpochRecoveryProbe {
			report,
			network,
			xpub: self.vtxo_xpub(),
			verified_keys: scope.verified_keys,
			address: endpoint.address.clone(),
			transport_key: endpoint.info.server_pubkey,
			mailbox_key: endpoint.info.mailbox_pubkey,
		})
	}

	/// Initialize only an absent wallet from validated epoch-specific evidence.
	/// Existing properties, including their pin, are never rewritten.
	pub async fn create_recovered(
		network: bitcoin::Network,
		seed: &crate::WalletSeed,
		config: &crate::Config,
		db: &dyn crate::persist::BarkPersister,
		locks: &dyn crate::lock_manager::LockManager,
		proof: &EpochRecoveryProbe,
	) -> anyhow::Result<()> {
		let pin = proof
			.server_pubkey()
			.context("recovery has no unique verified epoch key")?;
		anyhow::ensure!(
			proof.network == network
				&& proof.address == config.server_address
				&& proof.xpub == bitcoin::bip32::Xpub::from_priv(&crate::SECP, &seed.vtxo),
			"recovered identity does not match epoch subtree"
		);
		anyhow::ensure!(
			config.expected_server_pubkey == Some(pin),
			"recovery configuration does not match verified pin"
		);
		let _create = locks
			.lock(
				&format!("{}.create", seed.fingerprint()),
				std::time::Duration::from_secs(5),
			)
			.await?;
		anyhow::ensure!(
			db.read_properties().await?.is_none(),
			"cannot overwrite existing recovery properties"
		);
		db.init_wallet(&crate::WalletProperties {
			network,
			fingerprint: seed.fingerprint(),
			server_pubkey: Some(pin),
			server_mailbox_pubkey: (pin == proof.transport_key).then_some(proof.mailbox_key),
		})
		.await?;
		Ok(())
	}

	/// Apply under the existing epoch pin using only the explicit recovery
	/// transport. Historical pins never enter ordinary cooperative owners.
	pub async fn recover_from_seed_via(
		&self,
		endpoint: &RecoveryEndpoint,
		evidence: Option<&Wallet>,
	) -> anyhow::Result<RecoveryReport> {
		if let Some(evidence) = evidence {
			anyhow::ensure!(
				evidence.vtxo_xpub() == self.vtxo_xpub()
					&& evidence.network().await? == self.network().await?,
				"probe belongs to another epoch"
			);
		}
		self.recover_from_seed_via_store(endpoint, evidence.map(|wallet| wallet.inner.db.as_ref()))
			.await
	}

	/// The same Apply engine can hydrate locked bodies from an encrypted probe
	/// store without opening a second seed-owning wallet. Ownership/pin/full-chain
	/// validation remains mandatory for every body before any adoption.
	pub async fn recover_from_seed_via_store(
		&self,
		endpoint: &RecoveryEndpoint,
		evidence: Option<&dyn crate::persist::BarkPersister>,
	) -> anyhow::Result<RecoveryReport> {
		endpoint.ensure_wallet(self, self.network().await?)?;
		let pin = self
			.properties()
			.await?
			.server_pubkey
			.context("recovery wallet has no fixed pin")?;
		anyhow::ensure!(endpoint.expected_epoch_pin.is_none_or(|expected| expected == pin),
			"recovery authorization does not match wallet epoch pin");
		let mut scope = RecoveryScope {
			endpoint,
			mode: RecoveryMode::Apply,
			pinned: Some(pin),
			verified_keys: HashSet::new(),
			pending_confirmation: self.pending_epoch_vtxo_ids(self.inner.db.as_ref()).await?,
			deferred_spendable: HashSet::new(),
		};
		if let Some(evidence) = evidence {
			scope.pending_confirmation.extend(self.pending_epoch_vtxo_ids(evidence).await?);
		}
		let mut report = self
			.recover_seed_using(&mut scope)
			.await
			.unwrap_or_else(|error| {
				warn!("Epoch recovery remote scan incomplete; retaining local evidence: {error:#}");
				RecoveryReport {
					malformed: true,
					..Default::default()
				}
			});
		self.replay_recovery_evidence(self.inner.db.as_ref(), &mut scope, &mut report)
			.await?;
		if let Some(evidence) = evidence {
			self.replay_recovery_evidence(evidence, &mut scope, &mut report)
				.await?;
		}
		let deferred = scope.deferred_spendable.into_iter().collect::<Vec<_>>();
		for chunk in deferred.chunks(MAX_NB_VTXO_IDS) {
			let bodies = self.inner.db.get_full_vtxos(chunk).await?;
			self.store_recovery_states(
				&mut report,
				bodies.into_iter().map(|vtxo| (vtxo, Ok(ServerStatusAdoption::Spendable))).collect(),
				RecoveryOrigin::Epoch { release_quarantine: false },
			).await?;
		}
		Ok(report)
	}

	async fn pending_epoch_vtxo_ids(
		&self,
		store: &dyn crate::persist::BarkPersister,
	) -> anyhow::Result<HashSet<VtxoId>> {
		Ok(store.get_vtxos_by_state(&[VtxoStateKind::Locked]).await?
			.into_iter()
			.filter(|vtxo| vtxo.state == VtxoState::EPOCH_RECOVERY_PENDING)
			.map(|vtxo| vtxo.id())
			.collect())
	}

	pub async fn has_pending_epoch_recovery(&self) -> anyhow::Result<bool> {
		Ok(!self.pending_epoch_vtxo_ids(self.inner.db.as_ref()).await?.is_empty())
	}

	/// Recheck quarantined bodies after discovery has finished. Only an
	/// independently observed own leaf may start recovered exit bookkeeping
	/// without a new, authorized seed recovery transport.
	pub async fn resume_pending_epoch_recovery_exits(&self) -> anyhow::Result<()> {
		let ids = self.pending_epoch_vtxo_ids(self.inner.db.as_ref()).await?
			.into_iter().collect::<Vec<_>>();
		if ids.is_empty() {
			return Ok(());
		}
		let pin = self.properties().await?.server_pubkey.context("recovery wallet has no fixed pin")?;
		let mut report = RecoveryReport::default();
		for chunk in ids.chunks(MAX_NB_VTXO_IDS) {
			for body in self.inner.db.get_full_vtxos(chunk).await? {
				let Some(user_pubkey) = body.user_pubkey() else { continue; };
				let owns_key = self.pubkey_keypair(&user_pubkey).await?
					.is_some_and(|(_, key)| key.public_key() == user_pubkey);
				if !owns_key || pin != body.server_pubkey() || self.validate_vtxo(&body).await.is_err() {
					continue;
				}
				if matches!(self.exit_chain_evidence(&body).await, Ok(ExitChainEvidence::OwnLeaf)) {
					self.record_recovered_exit(&mut report, &body).await?;
				}
			}
		}
		Ok(())
	}

	async fn recovery_evidence_keys(&self) -> anyhow::Result<([u8; 32], HashSet<bitcoin::secp256k1::PublicKey>)> {
		use bitcoin::hashes::{sha256, Hash, HashEngine};
		let mut ids = self.inner.db.get_all_vtxos().await?.into_iter()
			.map(|vtxo| vtxo.id()).collect::<Vec<_>>();
		ids.sort_unstable();
		let mut digest = sha256::Hash::engine();
		let mut keys = HashSet::new();
		for chunk in ids.chunks(MAX_NB_VTXO_IDS) {
			let mut bodies = self.inner.db.get_full_vtxos(chunk).await?;
			bodies.sort_unstable_by_key(|body| body.id());
			for body in bodies {
				digest.input(sha256::Hash::hash(&body.serialize()).as_byte_array());
				keys.extend(body.user_pubkey());
			}
		}
		Ok((sha256::Hash::from_engine(digest).to_byte_array(), keys))
	}

	async fn recovery_evidence_progress(
		&self,
		digest: [u8; 32],
		keys: &HashSet<bitcoin::secp256k1::PublicKey>,
	) -> anyhow::Result<RecoveryKeyEvidence> {
		let mut matched = 0u32;
		for key in keys {
			if let Some((_, derived)) = self.pubkey_keypair(key).await? {
				anyhow::ensure!(derived.public_key() == *key, "invalid recovery key evidence");
				matched += 1;
			}
		}
		Ok(RecoveryKeyEvidence { digest, matched, remaining: u32::try_from(keys.len())? - matched })
	}

	pub async fn recovery_key_evidence(&self) -> anyhow::Result<RecoveryKeyEvidence> {
		let (digest, keys) = self.recovery_evidence_keys().await?;
		self.recovery_evidence_progress(digest, &keys).await
	}

	/// Match one bounded window against persisted full bodies. Only a match
	/// reveals keys and callers must replay existing validation before Apply.
	pub async fn scan_recovery_key_window(
		&self,
		expected_digest: [u8; 32],
		indices: std::ops::Range<u32>,
	) -> anyhow::Result<Option<RecoveryKeyEvidence>> {
		anyhow::ensure!(!indices.is_empty() && indices.len() <= 1_000
			&& indices.end <= crate::MAX_VTXO_KEY_GAP_LIMIT, "invalid Ark recovery key window");
		let (digest, keys) = self.recovery_evidence_keys().await?;
		if digest != expected_digest {
			return Ok(None);
		}
		let highest = indices.rev().find(|index| {
			keys.contains(&self.inner.seed.derive_vtxo_keypair(*index).public_key())
		});
		if let Some(index) = highest {
			reveal_vtxo_keys_up_to(self, index).await?;
		}
		self.recovery_evidence_progress(digest, &keys).await.map(Some)
	}

	async fn replay_recovery_evidence(
		&self,
		evidence: &dyn crate::persist::BarkPersister,
		scope: &mut RecoveryScope<'_>,
		report: &mut RecoveryReport,
	) -> anyhow::Result<()> {
		let local = evidence.get_all_vtxos().await?;
		report.has_activity |= !local.is_empty();
		let ids = local
			.into_iter()
			.map(|v| v.id())
			.filter(|id| {
				!report.recovered.contains(*id)
					&& !report.skipped.contains(*id)
					&& !report.exited.contains(*id)
					&& !report.pending_confirmation.contains(*id)
			})
			.collect::<Vec<_>>();
		for chunk in ids.chunks(MAX_NB_VTXO_IDS) {
			let bodies = evidence.get_full_vtxos(chunk).await?;
			for body in &bodies {
				let Some(user_pubkey) = body.user_pubkey() else { continue; };
				if let Some(index) = evidence.get_public_key_idx(&user_pubkey).await? {
					if index < NB_NORMAL_CHILDREN
						&& self.inner.seed.derive_vtxo_keypair(index).public_key()
							== user_pubkey
					{
						reveal_vtxo_keys_up_to(self, index).await?;
					}
				}
			}
			let candidates = bodies.into_iter().map(|v| (v.id(), Some(v))).collect();
			self.recover_epoch_candidates(
				report,
				scope,
				candidates,
				self.inner.config.vtxo_key_gap_limit,
			)
			.await?;
		}
		Ok(())
	}

	pub async fn resume_recovered_exits_via(
		&self,
		ids: &[VtxoId],
		endpoint: &RecoveryEndpoint,
	) -> anyhow::Result<()> {
		endpoint.ensure_wallet(self, self.network().await?)?;
		let pin = self
			.properties()
			.await?
			.server_pubkey
			.context("recovery wallet has no fixed pin")?;
		let mut bodies = HashMap::new();
		let mut missing = Vec::new();
		for id in ids {
			match self.inner.db.get_full_vtxo(*id).await? {
				Some(body) => {
					bodies.insert(*id, body);
				}
				None => missing.push(*id),
			}
		}
		bodies.extend(
			self.fetch_vtxos_using(&missing, endpoint.connection.clone())
				.await?
				.0,
		);
		self.resume_owned_exit_bodies(ids, bodies, pin).await
	}

	/// Only already-checkpointed IDs with a complete local body may resume
	/// without the server; own full-chain proof and the original pin still gate it.
	pub async fn resume_recovered_exits_local(&self, ids: &[VtxoId]) -> anyhow::Result<()> {
        self.resume_recovered_exits_from_store(ids,None).await
    }

    pub async fn resume_recovered_exits_from_store(&self, ids: &[VtxoId], evidence: Option<&dyn crate::persist::BarkPersister>) -> anyhow::Result<()> {
		let pin = self
			.properties()
			.await?
			.server_pubkey
			.context("recovery wallet has no fixed pin")?;
		let mut bodies = HashMap::new();
		for id in ids {
			let mut body = self.inner.db.get_full_vtxo(*id).await?;
			if let (None, Some(evidence)) = (&body, evidence) {
				body = evidence.get_full_vtxo(*id).await?;
				if let Some(user_pubkey) = body.as_ref().and_then(|body| body.user_pubkey()) {
					if let Some(index) = evidence.get_public_key_idx(&user_pubkey).await? {
						if index < NB_NORMAL_CHILDREN
							&& self.inner.seed.derive_vtxo_keypair(index).public_key() == user_pubkey
						{
							reveal_vtxo_keys_up_to(self, index).await?;
						}
					}
				}
			}
			bodies.insert(*id, body.context("recorded recovery exit body unavailable")?);
		}
		self.resume_owned_exit_bodies(ids, bodies, pin).await
	}

	async fn resume_owned_exit_bodies(
		&self,
		ids: &[VtxoId],
		bodies: HashMap<VtxoId, Vtxo<Full>>,
		pin: bitcoin::secp256k1::PublicKey,
	) -> anyhow::Result<()> {
		let pubkeys = bodies.values().filter_map(|v| v.user_pubkey()).collect::<Vec<_>>();
		let keys = self
			.find_vtxo_keypairs(pubkeys, self.inner.config.vtxo_key_gap_limit)
			.await?;
		let mut report = RecoveryReport::default();
		for id in ids {
			let vtxo = bodies
				.get(id)
				.context("recorded recovery exit body unavailable")?;
			anyhow::ensure!(
				vtxo.user_pubkey().is_some_and(|key| keys.contains_key(&key)) && vtxo.server_pubkey() == pin,
				"recorded recovery exit does not belong to this epoch pin"
			);
			self.validate_vtxo(vtxo).await?;
			anyhow::ensure!(
				self.check_vtxo_onchain_status(&mut report, vtxo, true)
					.await?,
				"recorded own exit is not currently proved on-chain"
			);
		}
		Ok(())
	}
	async fn recover_seed_using(
		&self,
		scope: &mut RecoveryScope<'_>,
	) -> anyhow::Result<RecoveryReport> {
		let mut report = RecoveryReport::default();
		let gap_limit = self.inner.config.vtxo_key_gap_limit;

		// The xpub lookup comes first: it needs no backup and no gap limit, and
		// it reveals every key up to its highest VTXO, so the mailbox scans find
		// their keys in the database. Its failure is reported at the end: the
		// mailboxes are still worth a try.
		let xpub_result = self.recover_from_xpub(&mut report, scope).await;
		report.xpub_supported = xpub_result.as_ref().ok().copied();
		if let Err(e) = &xpub_result {
			warn!(
				"VTXO recovery by xpub failed, continuing with the mailboxes: {:#}",
				e
			);
		}

		// A VTXO the lookup settled keeps the state it was given, so the server
		// is only asked about the VTXOs the lookup missed. One it failed on is
		// resolved again, by the mailbox scans or by the retries below.
		let mut seen = report
			.recovered
			.ids()
			.chain(report.skipped.ids())
			.chain(report.foreign.ids())
			.chain(report.exited.ids())
			.chain(report.pending_confirmation.ids())
			.collect::<HashSet<_>>();

		// The regular mailbox comes next: its arkoor messages carry full vtxos,
		// so a duplicate in the recovery mailbox needs no fetch.
		let keypair = self.mailbox_keypair();
		self.scan_mailbox_for_recovery(&mut report, scope, &keypair, gap_limit, &mut seen)
			.await?;

		let keypair = self.recovery_mailbox_keypair();
		self.scan_mailbox_for_recovery(&mut report, scope, &keypair, gap_limit, &mut seen)
			.await?;

		// Unmatched ids in our own seed-derived mailbox are suspicious: most
		// likely an owned VTXO whose key sits beyond the gap limit (funds may be
		// missing), not a stranger's id. Retrying won't help these — only a wider
		// gap limit can match them — so they get their own warning.
		if !report.foreign.is_empty() {
			warn!(
				"Recovery found {} vtxo(s) not derivable from this seed within the \
				gap limit ({gap_limit}); if any are ours they were not recovered: {:?}",
				report.foreign.len(),
				report.foreign,
			);
		}

		// We retry 3 times to recover the failed VTXOs.
		for _ in 0..3 {
			if report.failed.is_empty() {
				break;
			}

			let candidates = report.failed.ids().map(|id| (id, None)).collect::<Vec<_>>();
			self.recover_epoch_candidates(&mut report, scope, candidates, gap_limit)
				.await?;
		}

		// Claim the outputs of the round participations recovery rebuilt.
		if scope.mode != RecoveryMode::Inspect && scope.cooperative() {
			if let Err(e) = self.sync_pending_rounds().await {
				report.malformed = true;
				warn!("Error syncing recovered round participations: {:#}", e);
			}
		}

		if report.is_complete() {
			info!(
				"Recovered {} spendable vtxos from the server and the recovery mailbox ({} skipped)",
				report.recovered.len(), report.skipped.len(),
			);
		} else if !report.failed.is_empty() {
			warn!(
				"Recovery incomplete: recovered {} spendable vtxos, but {} could not be \
				checked due to errors; funds may be missing — retry recovery to recover \
				them ({} skipped). Failed vtxos: {:?}",
				report.recovered.len(),
				report.failed.len(),
				report.skipped.len(),
				report.failed,
			);
		}

		xpub_result?;
		if scope.mode == RecoveryMode::Apply && !self.pending_round_states().await?.is_empty() {
			report.malformed = true;
		}
		report.scan_finished = true;
		Ok(report)
	}
}

#[cfg(test)]
mod test {
	use super::*;
	use bitcoin::Amount;
	use bitcoin::hashes::Hash;

	fn dummy_id(vout: u32) -> VtxoId {
		bitcoin::OutPoint::new(bitcoin::Txid::all_zeros(), vout).into()
	}

	/// `is_complete` hinges on whether any VTXO went unaccounted for: a `skipped`
	/// VTXO is a clean decision, whereas a `failed` VTXO or a `foreign` id both
	/// mean funds may be missing and the scan is incomplete.
	#[test]
	fn recovery_report_completeness() {
		let clean = RecoveryReport {
			recovered: RecoveryReportEntry(BTreeMap::from([(dummy_id(0), Some(Amount::from_sat(1000)))])),
			skipped: RecoveryReportEntry(BTreeMap::from([(dummy_id(1), Some(Amount::from_sat(1000)))])),
			foreign: RecoveryReportEntry(BTreeMap::new()),
			failed: RecoveryReportEntry(BTreeMap::new()),
			exited: RecoveryReportEntry(BTreeMap::new()),
			not_found: RecoveryReportEntry(BTreeMap::from([(dummy_id(3), None)])),
			..Default::default()
		};
		assert!(clean.is_complete(),
			"recovered, skipped and not found VTXOs are clean decisions, not failures");

		assert!(RecoveryReport::default().is_complete(),
			"an empty report is trivially complete");
		assert!(!RecoveryReport {
			failed: RecoveryReportEntry(BTreeMap::from([(dummy_id(0), Some(Amount::from_sat(1000)))])),
			..Default::default()
		}.is_complete(), "a failed VTXO means recovery is incomplete");
		assert!(!RecoveryReport {
			foreign: RecoveryReportEntry(BTreeMap::from([(dummy_id(2), Some(Amount::from_sat(1000)))])),
			..Default::default()
		}.is_complete(), "a foreign id is likely an owned VTXO beyond the gap limit, so recovery is incomplete");
	}

	/// A VTXO is abandoned once its failed attempts reach the budget, and a
	/// decision before that resets its count.
	#[test]
	fn recovery_report_abandons_after_max_attempts() {
		let amount = Some(Amount::from_sat(1000));
		let mut report = RecoveryReport::default();
		for _ in 1..MAX_RECOVERY_ATTEMPTS {
			report.push_failed_attempt(dummy_id(0), amount);
		}
		assert!(report.failed().contains(dummy_id(0)), "below the budget the VTXO is failed");

		report.push_failed_attempt(dummy_id(0), None);
		assert!(!report.failed().contains(dummy_id(0)), "an abandoned VTXO is not failed");
		assert_eq!(report.abandoned().0.get(&dummy_id(0)), Some(&amount),
			"the abandoned VTXO keeps the amount it was failed with");
		assert!(report.contains(dummy_id(0)), "scans must skip an abandoned VTXO");
		assert!(!report.is_complete(), "an abandoned VTXO means funds may be missing");

		for _ in 1..MAX_RECOVERY_ATTEMPTS {
			report.push_failed_attempt(dummy_id(1), amount);
		}
		report.clear_failed(dummy_id(1));
		report.push_failed_attempt(dummy_id(1), amount);
		assert!(report.failed().contains(dummy_id(1)), "a decision resets the attempt count");
	}
}
