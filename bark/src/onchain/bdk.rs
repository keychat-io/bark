use std::collections::{HashMap, HashSet};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use anyhow::Context;
use bdk_esplora::EsploraAsyncExt;
#[cfg(feature = "bitcoind-rpc")]
use bdk_wallet::chain::CheckPoint;
use bdk_wallet::chain::{Anchor, CanonicalizationParams, ChainPosition, ConfirmationBlockTime, Indexer, TxUpdate};
use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::Wallet as BdkWallet;
use bdk_wallet::coin_selection::DefaultCoinSelectionAlgorithm;
use bdk_wallet::signer::SignersContainer;
use bdk_wallet::{Balance, KeychainKind, LoadError, LocalOutput, TxBuilder, TxOrdering, Update};
use bitcoin::{
	Address, Amount, FeeRate, Network, OutPoint, Psbt, Script, Sequence, Transaction, TxIn, TxOut,
	Txid, Weight, bip32, psbt,
};
use log::{debug, error, info, trace, warn};

use ark::vtxo::policy::signing::VtxoSigner;
#[cfg(feature = "bitcoind-rpc")]
use bitcoin_ext::BlockDelta;
use bitcoin_ext::{BlockHeight, DEEPLY_CONFIRMED, TransactionExt};
use bitcoin_ext::bdk::{CpfpInternalError, WalletExt, KEYCHAIN};
use bitcoin_ext::cpfp::CpfpError;

use crate::Wallet;
use crate::chain::{ChainSource, ChainSourceClient};
use crate::exit::{ExitVtxo, ExitState};
use crate::onchain::{CpfpWalkEstimate, FundingShortfall, LocalUtxo, MakeCpfpFees, Utxo, OnchainWalletTrait, WalletTxInfo};
use crate::persist::BarkPersister;
use crate::psbtext::PsbtInputExt;

const STOP_GAP: usize = 50;
const PARALLEL_REQS: usize = 4;
#[cfg(feature = "bitcoind-rpc")]
const GENESIS_HEIGHT: BlockHeight = BlockHeight::ZERO;

#[derive(Debug, thiserror::Error)]
#[error("The next Bitcoin address is beyond the seed recovery scan window")]
pub struct ReceiveAddressRecoveryWindowExceeded;

/// Minimum age (by `last_seen`) a locally-unconfirmed tx must reach before a
/// sync is allowed to evict it for being absent from the node's mempool.
///
/// A tx is marked seen (`apply_unconfirmed_txs`) as soon as it's signed, not
/// once it's actually reached the node: e.g. a board's funding tx is applied
/// locally in `finish_psbt`, then only broadcast after a cosign round-trip
/// with the Ark server. Without this grace period, a sync landing in that gap
/// would see the tx as absent from the node's mempool and evict it, handing
/// its inputs back to the next coin selection while the "evicted" tx is still
/// in flight and about to land in the mempool anyway -- a self-inflicted
/// double-spend. A tx that's genuinely gone just gets evicted one sync later.
const ONCHAIN_EVICTION_GRACE_SECS: u64 = 30;

impl From<LocalOutput> for LocalUtxo {
	fn from(value: LocalOutput) -> Self {
		LocalUtxo {
			outpoint: value.outpoint,
			amount: value.txout.value,
			confirmation_height: value.chain_position.confirmation_height_upper_bound()
				.map(BlockHeight::new),
		}
	}
}

/// Trait extension for TxBuilder to add exit outputs
///
/// When used, the resulting PSBT should be signed using
/// [crate::exit::Exit::sign_exit_claim_inputs].
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait TxBuilderExt: Send + Sync {
	async fn add_exit_claim_inputs(
		&mut self,
		wallet: &Wallet,
		exit_outputs: &[&ExitVtxo],
	) -> anyhow::Result<()>;
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl<Cs: Send + Sync> TxBuilderExt for TxBuilder<'_, Cs> {
	async fn add_exit_claim_inputs(
		&mut self,
		wallet: &Wallet,
		exit_outputs: &[&ExitVtxo],
	) -> anyhow::Result<()> {
		self.version(2);

		for input in exit_outputs {
			if !matches!(input.state(), ExitState::Claimable(..)) {
				bail!("VTXO exit is not spendable");
			}

			// Claiming an exit needs the full vtxo: the PSBT input embeds the
			// serialized full bytes (including the genesis chain) so the
			// claim signer can reconstruct the spend.
			let vtxo = wallet.inner.db.get_full_vtxo(input.id()).await?
				.context(format!("Unable to load VTXO for exit: {}", input.id()))?;
			let mut psbt_in = psbt::Input::default();
			psbt_in.set_exit_claim_input(&vtxo);
			psbt_in.witness_utxo = Some(TxOut {
				script_pubkey: vtxo.output_script_pubkey(),
				value: vtxo.amount(),
			});

			let clause = wallet.find_signable_clause(&vtxo).await
				.context("Cannot sign vtxo")?;

			let witness_weight = {
				let witness_size = clause.witness_size(&vtxo);
				Weight::from_witness_data_size(witness_size as u64)
			};

			self.add_foreign_utxo_with_sequence(
				vtxo.point(),
				psbt_in,
				witness_weight,
				clause.sequence().unwrap_or(Sequence::ZERO),
			).expect("error adding foreign utxo for claim input");
		}

		Ok(())
	}
}

/// Map the internal BDK CPFP error onto the public [CpfpError] surface.
fn cpfp_internal_to_error(e: CpfpInternalError) -> CpfpError {
	match e {
		CpfpInternalError::General(s) => CpfpError::InternalError(s),
		CpfpInternalError::Create(e) => CpfpError::CreateError(e.to_string()),
		CpfpInternalError::Extract(e) => CpfpError::FinalizeError(e.to_string()),
		CpfpInternalError::Fee() => CpfpError::InternalError(CpfpInternalError::Fee().to_string()),
		CpfpInternalError::FinalizeError(s) => CpfpError::FinalizeError(s),
		CpfpInternalError::InsufficientConfirmedFunds(f) => {
			CpfpError::InsufficientConfirmedFunds {
				needed: f.needed, available: f.available,
			}
		},
		CpfpInternalError::NoFeeAnchor(txid) => CpfpError::NoFeeAnchor(txid),
		CpfpInternalError::Signer(e) => CpfpError::SigningError(e.to_string()),
	}
}

/// A throwaway, in-memory replica of a wallet, used for estimating and presigning CPFP children.
///
/// The broadcast walk inserts CPFP children into the wallet, which BDK can't undo. Running it on
/// a replica keeps that mutation off the live wallet.
pub struct WalletReplica {
	inner: BdkWallet,
}

impl WalletReplica {
	/// Build a replica from a snapshot of `wallet`'s live components (chain, tx graph, keychain
	/// index and locked outpoints — staged changes included), so the replica builds transactions
	/// exactly like the original would. It holds no keys.
	pub fn new(wallet: &BdkWallet) -> Result<WalletReplica, LoadError> {
		let mut changeset = bdk_wallet::ChangeSet {
			network: Some(wallet.network()),
			local_chain: wallet.local_chain().initial_changeset(),
			tx_graph: wallet.tx_graph().initial_changeset(),
			indexer: wallet.spk_index().initial_changeset(),
			..Default::default()
		};
		for (keychain, descriptor) in wallet.keychains() {
			match keychain {
				KeychainKind::External => changeset.descriptor = Some(descriptor.clone()),
				KeychainKind::Internal => changeset.change_descriptor = Some(descriptor.clone()),
			}
		}
		changeset.locked_outpoints.outpoints = wallet.list_locked_outpoints()
			.map(|outpoint| (outpoint, true))
			.collect();

		let inner = BdkWallet::load()
			.check_network(wallet.network())
			.load_wallet_no_persist(changeset)?
			.expect("changeset carries a descriptor");

		Ok(WalletReplica { inner })
	}

	/// Mark the given wave's children as confirmed at the replica tip, so the next wave can
	/// spend their change.
	fn confirm_cpfp_children(&mut self, txids: impl IntoIterator<Item = Txid>) {
		let mut tx_update = TxUpdate::default();
		let block = ConfirmationBlockTime {
			block_id: self.inner.latest_checkpoint().block_id(),
			confirmation_time: 0,
		};
		for txid in txids {
			tx_update.anchors.insert((block, txid));
		}
		self.inner.apply_update(Update { tx_update, ..Default::default() })
			.expect("anchor block is the replica's own tip");
	}

	/// The package fee a signed child commits: everything its inputs bring in beyond its own
	/// outputs (the parent is zero-fee).
	fn package_fee(&self, parent: &Transaction, child: &Transaction) -> Amount {
		let (_, anchor_txout) = parent.fee_anchor()
			.expect("make_signed_p2a_cpfp succeeded on this parent");
		// The replica wallet knows all inputs but the anchor.
		let funding_value = anchor_txout.value + child.input.iter()
			.filter_map(|input| {
				self.inner.tx_graph().get_txout(input.previous_output)
					.map(|txout| txout.value)
			})
			.sum::<Amount>();
		funding_value.checked_sub(child.output_value()).unwrap_or_default()
	}

	/// Sign a CPFP child per parent, grouped into broadcast waves; see
	/// [OnchainWalletTrait::presign_p2a_cpfp_walk] for the wave semantics.
	///
	/// A wave models one block: children signed within it spend only coins confirmed before it
	/// and are inserted unconfirmed, so BDK's own coin selection keeps concurrent chains funded
	/// disjointly. At wave end the children confirm and the next wave begins. Stops when no
	/// chain can advance (funds ran out), returning a leading run per exit. An RBF minimum can
	/// push a child's fee above rate × weight.
	///
	/// `relayed` transactions confirm with the first wave, which may sign nothing. Children are
	/// signed with `signers`.
	pub fn sign_p2a_cpfp_walk(
		&mut self,
		exits: &[Vec<(Transaction, MakeCpfpFees)>],
		relayed: &[Txid],
		signers: &[&SignersContainer],
	) -> Result<Vec<Vec<(Transaction, Amount)>>, CpfpInternalError> {
		let all_parents = exits.iter().flatten()
			.map(|(parent, _)| parent.compute_txid())
			.chain(relayed.iter().copied())
			.collect::<HashSet<_>>();
		let mut confirmed = HashSet::new();
		let mut cursors = vec![0usize; exits.len()];
		let mut waves = Vec::new();
		loop {
			let mut wave = Vec::new();
			for (parents, cursor) in exits.iter().zip(cursors.iter_mut()) {
				let Some((parent, fees)) = parents.get(*cursor) else {
					continue;
				};
				// A package can only broadcast once every in-set parent its exit tx spends has
				// confirmed, which includes this exit's own previous package.
				let gated = parent.input.iter().any(|input| {
					let prev = input.previous_output.txid;
					all_parents.contains(&prev) && !confirmed.contains(&prev)
				});
				if gated {
					continue;
				}
				let child = match self.inner.make_signed_p2a_cpfp(parent, *fees, signers) {
					Ok(child) => child,
					// Skip for now; the next wave's confirmed change may cover it.
					Err(CpfpInternalError::InsufficientConfirmedFunds(_)) => continue,
					Err(e) => return Err(e),
				};
				let fee = self.package_fee(parent, &child);
				self.inner.apply_unconfirmed_txs([(child.clone(), 0)]);
				wave.push((parent.compute_txid(), child, fee));
				*cursor += 1;
			}
			let first_wave = waves.is_empty();
			if wave.is_empty() && !(first_wave && !relayed.is_empty()) {
				// No chain advanced: another wave can't change anything.
				break;
			}
			self.confirm_cpfp_children(wave.iter().map(|(_, child, _)| child.compute_txid()));
			confirmed.extend(wave.iter().map(|(parent_txid, _, _)| *parent_txid));
			if first_wave {
				confirmed.extend(relayed.iter().copied());
			}
			waves.push(wave.into_iter().map(|(_, child, fee)| (child, fee)).collect());
		}

		if waves.iter().all(Vec::is_empty) {
			waves.clear();
		}
		Ok(waves)
	}

	/// Build one CPFP child per parent, funding each from confirmed coins and recycling each
	/// child's change into the next (the serial order the packages really confirm in). Each child
	/// is returned with the exact package fee it commits, which an RBF minimum can push above
	/// rate × weight. Stops early when confirmed funds run out, reporting the shortfall.
	pub fn estimate_p2a_cpfp_walk(
		&mut self,
		parents: &[(Transaction, MakeCpfpFees)],
		signers: &[&SignersContainer],
	) -> Result<CpfpWalkEstimate, CpfpInternalError> {
		let mut children = Vec::with_capacity(parents.len());
		for (parent, fees) in parents {
			let child = match self.inner.make_signed_p2a_cpfp(parent, *fees, signers) {
				Ok(child) => child,
				Err(CpfpInternalError::InsufficientConfirmedFunds(e)) => {
					return Ok(CpfpWalkEstimate {
						children,
						shortfall: Some(FundingShortfall {
							needed: e.needed,
							available: e.available,
						}),
					});
				},
				Err(e) => return Err(e),
			};

			let fee = self.package_fee(parent, &child);
			self.inner.apply_unconfirmed_txs([(child.clone(), 0)]);
			self.confirm_cpfp_children([child.compute_txid()]);

			children.push((child, fee));
		}

		Ok(CpfpWalkEstimate { children, shortfall: None })
	}

	/// The highest drain-keychain index this replica revealed, covering the change addresses of
	/// the children it signed, or `None` if it revealed none.
	///
	/// Presigning reveals the real wallet up to this index; that is a no-op when the walk signed
	/// nothing, since the replica starts from the real wallet's own index.
	fn revealed_change_index(&self) -> Option<u32> {
		self.inner.derivation_index(change_keychain(&self.inner))
	}
}

// BDK maps change to External for a single-descriptor wallet. Its address
// methods account for that mapping, while derivation_index uses the raw keychain.
fn change_keychain(wallet: &BdkWallet) -> KeychainKind {
	if wallet.keychains().any(|(keychain, _)| keychain == KeychainKind::Internal) {
		KeychainKind::Internal
	} else {
		KEYCHAIN
	}
}

/// A basic wrapper around the bdk wallet to showcase
/// how to use bark with an external onchain wallet.
///
/// Note: BDK wallet already implements all the traits
/// to be used as an onboard and exit wallet, so that
/// wrapper only needs to proxy the methods.
pub struct OnchainWallet {
	pub inner: BdkWallet,
	signers: [SignersContainer; 2],
	db: Arc<dyn BarkPersister>,
	journal_rebroadcast_exclusions: HashSet<Txid>,
	unproven_board_txids: HashSet<Txid>,
	journal_board_expiries: HashMap<Txid, BlockHeight>,
	// Declared last: release only after BDK and persistence fields are dropped.
	resource_lock: Option<Box<dyn crate::lock_manager::LockManager>>,
}

impl Deref for OnchainWallet {
	type Target = BdkWallet;

	fn deref(&self) -> &Self::Target {
		&self.inner
	}
}

impl DerefMut for OnchainWallet {
	fn deref_mut(&mut self) -> &mut Self::Target {
		&mut self.inner
	}
}
impl OnchainWallet {
	/// Build a proposal using confirmed funding only. Exclude pending outputs
	/// before BDK selects coins; the ordinary builder retains its existing policy.
	pub async fn prepare_tx_confirmed(
		&mut self,
		destinations: &[(Address, Amount)],
		fee_rate: FeeRate,
	) -> anyhow::Result<Psbt> {
		self.prepare_tx_with_policy(destinations, fee_rate, true)
	}

	fn prepare_tx_with_policy(
		&mut self,
		destinations: &[(Address, Amount)],
		fee_rate: FeeRate,
		confirmed_only: bool,
	) -> anyhow::Result<Psbt> {
		let excluded = self.inner.list_unspent()
			.filter(|u| (confirmed_only && u.chain_position.confirmation_height_upper_bound().is_none())
				|| (!u.chain_position.is_confirmed() && self.unproven_board_txids.contains(&u.outpoint.txid)))
			.map(|u| u.outpoint)
			.collect();
		// A reviewed PSBT is unsigned and reserves no inputs. Let those
		// proposals reuse one unused Internal script until a transaction
		// actually uses it. BDK's automatic drain marks it used on every quote.
		let review_change = confirmed_only.then(|| {
			self.inner.next_unused_address(KeychainKind::Internal).address.script_pubkey()
		});
		let mut b = self.inner.build_tx();
		b.ordering(TxOrdering::Untouched);
		for (dest, amount) in destinations {
			b.add_recipient(dest.script_pubkey(), *amount);
		}
		b.fee_rate(fee_rate);
		b.unspendable(excluded);
		if let Some(change) = review_change {
			b.drain_to(change);
		}
		b.finish().context("error building tx")
	}
    /// Retain an already acquired dataset lock for the full wallet lifetime.
    pub fn retain_resource_lock(&mut self, lock: Box<dyn crate::lock_manager::LockManager>) {
        assert!(self.resource_lock.is_none(), "onchain dataset lock already attached");
        self.resource_lock = Some(lock);
    }
	pub async fn load_or_create(
		network: Network,
		seed: [u8; 64],
		db: Arc<dyn BarkPersister>,
	) -> anyhow::Result<Self> {
		let xpriv = bip32::Xpriv::new_master(network, &seed).expect("valid seed");
		let external = bdk_wallet::template::Bip86(xpriv, KeychainKind::External);
		let internal = bdk_wallet::template::Bip86(xpriv, KeychainKind::Internal);
		let mut changeset = db
			.initialize_bdk_wallet()
			.await
			.context("error reading bdk wallet state")?;
		let migration = if changeset.descriptor.is_some() && changeset.change_descriptor.is_none() {
			let (descriptor, _) = internal
				.clone()
				.into_wallet_descriptor(&bitcoin::secp256k1::Secp256k1::new(), network.into())?;
			changeset.change_descriptor = Some(descriptor.clone());
			Some(bdk_wallet::ChangeSet {
				change_descriptor: Some(descriptor),
				..Default::default()
			})
		} else {
			None
		};
		let existing = BdkWallet::load()
			.descriptor(KeychainKind::External, Some(external.clone()))
			.descriptor(KeychainKind::Internal, Some(internal.clone()))
			.check_network(network)
			.load_wallet_no_persist(changeset)?;
		let is_new = existing.is_none();
		let inner = match existing {
			Some(wallet) => wallet,
			None => BdkWallet::create(external.clone(), internal.clone())
				.network(network)
				.create_wallet_no_persist()?,
		};
		let signers = [
			inner.build_keychain_signers(KeychainKind::External, external)
				.context("error building receive signers")?,
			inner.build_keychain_signers(KeychainKind::Internal, internal)
				.context("error building change signers")?,
		];
		let mut wallet = Self {
			inner,
			signers,
			db,
			journal_rebroadcast_exclusions: HashSet::new(),
			unproven_board_txids: HashSet::new(),
			journal_board_expiries: HashMap::new(),
			resource_lock: None,
		};
		// Validate both descriptors and signing keys before committing anything.
		if let Some(migration) = migration {
			wallet.db.store_bdk_wallet_changeset(&migration)
				.await.context("error adding bdk change descriptor")?;
		}
		if is_new {
			wallet.persist().await?;
		}
		Ok(wallet)
	}

	/// Return the next unused external address without consuming another index
	/// on repeated UI refreshes.
	pub async fn current_unused_address(&mut self) -> anyhow::Result<Address> {
		let ret = self
			.inner
			.next_unused_address(KeychainKind::External)
			.address;
		self.persist().await?;
		Ok(ret)
	}

	/// Reveal an explicit new receive address within the seed scan's reachable
	/// window. Only confirmed uses, including already-spent outputs, extend it.
	pub async fn new_recoverable_receive_address(&mut self) -> anyhow::Result<Address> {
		let next = self.inner.next_derivation_index(KeychainKind::External);
		let gap = STOP_GAP as u32;
		let mut reachable = gap - 1;
		if next > reachable {
			let mut used = self
				.inner
				.list_output()
				.filter(|output| {
					output.keychain == KeychainKind::External
						&& output.chain_position.is_confirmed()
				})
				.map(|output| output.derivation_index)
				.collect::<Vec<_>>();
			used.sort_unstable();
			for index in used {
				if index > reachable {
					break;
				}
				reachable = reachable.max(index.saturating_add(gap));
				if next <= reachable {
					break;
				}
			}
		}
		ensure!(
			next <= reachable,
			ReceiveAddressRecoveryWindowExceeded
		);
		self.address().await
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl OnchainWalletTrait for OnchainWallet {
	async fn balance(&self) -> Amount {
		self.inner.balance().total()
	}

	async fn address(&mut self) -> anyhow::Result<Address> {
		let ret = self.inner.reveal_next_address(bdk_wallet::KeychainKind::External).address;
		self.persist().await?;
		Ok(ret)
	}

	async fn sync(&mut self, chain: &ChainSource) -> anyhow::Result<()> {
		OnchainWallet::sync(self, chain).await
	}

	async fn is_mine(&self, spk: &Script) -> anyhow::Result<bool> {
		Ok(self.inner.is_mine(spk.to_owned()))
	}

	async fn register_tx(&mut self, tx: &Transaction) -> anyhow::Result<()> {
		let mut seen_at = bark_runtime::timestamp_secs();
		if let Some(evicted_at) = self.inner.tx_graph().get_last_evicted(tx.compute_txid()) {
			// A locally accepted transaction remains relevant even when a chain
			// observation evicted it in the same second. BDK needs a later timestamp.
			seen_at = seen_at.max(evicted_at.checked_add(1).context("transaction eviction timestamp overflow")?);
		}
		self.inner.apply_unconfirmed_txs([(tx.clone(), seen_at)]);
		self.persist().await
	}

	async fn evict_tx(&mut self, txid: Txid) -> anyhow::Result<()> {
		self.inner.apply_evicted_txs([(txid, bark_runtime::timestamp_secs())]);
		self.persist().await
	}

	async fn prepare_tx(
		&mut self,
		destinations: &[(Address, Amount)],
		fee_rate: FeeRate,
	) -> anyhow::Result<Psbt> {
		self.prepare_tx_with_policy(destinations, fee_rate, false)
	}

	async fn prepare_drain_tx(
		&mut self,
		destination: Address,
		fee_rate: FeeRate,
	) -> anyhow::Result<Psbt> {
		let mut b = self.build_tx();
		b.drain_to(destination.script_pubkey());
		b.fee_rate(fee_rate);
		b.drain_wallet();
		b.finish().context("error building tx")
	}

	async fn sign_psbt(&mut self, psbt: Psbt) -> anyhow::Result<Psbt> {
		OnchainWallet::sign_psbt(self, psbt).await
	}

	async fn finish_psbt(&mut self, mut psbt: Psbt) -> anyhow::Result<Psbt> {
		#[allow(deprecated)]
		let opts = bdk_wallet::SignOptions {
			trust_witness_utxo: true,
			..Default::default()
		};
		let finalized = self.inner.sign_with_signers(&mut psbt, &self.signers.each_ref(), opts)
			.context("signing error")?;
		ensure!(finalized, "failed to succesfully sign the tx");
		let tx = psbt.clone().extract_tx()?;
		self.inner.apply_unconfirmed_txs([(tx, bark_runtime::timestamp_secs())]);
		self.persist().await?;
		Ok(psbt)
	}

	async fn make_signed_p2a_cpfp(
		&mut self,
		tx: &Transaction,
		fees: MakeCpfpFees,
	) -> Result<Transaction, CpfpError> {
		self.check_cpfp_parent(tx)?;
		WalletExt::make_signed_p2a_cpfp(&mut self.inner, tx, fees, &self.signers.each_ref())
			.inspect_err(|e| error!("Error creating signed P2A CPFP: {}", e))
			.map_err(cpfp_internal_to_error)
	}
	fn estimate_p2a_cpfp_walk(
		&self,
		parents: &[(Transaction, MakeCpfpFees)],
	) -> Result<CpfpWalkEstimate, CpfpError> {
		for (parent, _) in parents {
			self.check_cpfp_parent(parent)?;
		}
		WalletReplica::new(&self.inner)
			.map_err(|e| CpfpError::InternalError(format!("failed to build estimation wallet: {}", e)))
			.and_then(|mut w| w.estimate_p2a_cpfp_walk(parents, &self.signers.each_ref()).map_err(cpfp_internal_to_error))
			.inspect_err(|e| error!("Error estimating P2A CPFP walk: {}", e))
	}

	async fn presign_p2a_cpfp_walk(
		&mut self,
		exits: &[Vec<(Transaction, MakeCpfpFees)>],
		relayed: &[Txid],
	) -> Result<Vec<Vec<(Transaction, Amount)>>, CpfpError> {
		for (parent, _) in exits.iter().flatten() {
			self.check_cpfp_parent(parent)?;
		}
		let mut replica = WalletReplica::new(&self.inner)
			.map_err(|e|
				CpfpError::InternalError(format!("failed to build wallet replica: {}", e)),
			)?;
		let waves = replica.sign_p2a_cpfp_walk(exits, relayed, &self.signers.each_ref())
			.map_err(cpfp_internal_to_error)?;

		// The children pay change to addresses only the replica derived, so reveal them here or
		// the wallet would discover the broadcast chain one child per sync.
		if let Some(index) = replica.revealed_change_index() {
			let _ = self.inner.reveal_addresses_to(change_keychain(&self.inner), index).last();
			self.persist().await.map_err(|e| CpfpError::StoreError(e.to_string()))?;
		}
		Ok(waves)
	}

	async fn store_signed_p2a_cpfp(&mut self, tx: &Transaction) -> anyhow::Result<(), CpfpError> {
		self.inner.apply_unconfirmed_txs([(tx.clone(), bark_runtime::timestamp_secs())]);
		trace!("Unconfirmed txs: {:?}", self.unconfirmed_txids().collect::<Vec<_>>());
		self.persist().await
			.map_err(|e| CpfpError::StoreError(e.to_string()))
	}
}

impl OnchainWallet {
	/// Shared Bitcoin owns broadcasts for replacements and their ancestors.
	pub fn set_journal_rebroadcast_exclusions(&mut self, txids: HashSet<Txid>) {
		self.journal_rebroadcast_exclusions = txids;
	}

	/// Protect signed board inputs while the application waits for exit evidence.
	/// Retain original expiries for all journal-owned board funding transactions.
	pub async fn protect_unproven_boards(
		&mut self, txids: HashSet<Txid>, inputs: HashSet<OutPoint>, released: HashSet<OutPoint>,
		board_expiries: HashMap<Txid, BlockHeight>,
	) -> anyhow::Result<()> {
		self.unproven_board_txids = txids;
		self.journal_board_expiries = board_expiries;
		for &input in &released {
			self.inner.unlock_outpoint(input);
		}
		for input in inputs {
			self.inner.lock_outpoint(input);
		}
		if let Err(error) = self.persist().await {
			// A failed commit leaves the release pending in the funding journal.
			// Keep the in-process wallet conservative until that commit can retry.
			for input in released {
				self.inner.lock_outpoint(input);
			}
			return Err(error);
		}
		Ok(())
	}

	pub fn is_outpoint_locked(&self, outpoint: OutPoint) -> bool {
		self.inner.is_outpoint_locked(outpoint)
	}

	/// Confirmed wallet funding eligible for automatic input selection.
	pub fn spendable_confirmed_balance(&self) -> Amount {
		let wallet = &self.inner;
		wallet.tx_graph().balance(
			wallet.local_chain(),
			wallet.latest_checkpoint().block_id(),
			CanonicalizationParams::default(),
			wallet.spk_index().outpoints().iter().cloned()
				.filter(|(_, outpoint)| !wallet.is_outpoint_locked(*outpoint)),
			|_, _| false,
		).confirmed
	}

	fn check_cpfp_parent(&self, parent: &Transaction) -> Result<(), CpfpError> {
		let id = parent.compute_txid();
		if self.unproven_board_txids.contains(&id) && !self.inner.transactions()
			.any(|tx| tx.tx_node.txid == id && tx.chain_position.is_confirmed())
		{
			return Err(CpfpError::InternalError("Board funding lacks exit evidence".into()));
		}
		Ok(())
	}

	/// Supersede local mempool ordering without discarding transaction or block evidence.
	pub async fn restore_journal_replacement(&mut self, head: &Transaction, ancestors: &[Txid]) -> anyhow::Result<()> {
		let evictions = ancestors.iter().filter_map(|&txid| {
			self.inner.tx_graph().get_tx_node(txid)?.last_seen.map(|seen| (txid, seen))
		}).collect::<Vec<_>>();
		self.inner.apply_evicted_txs(evictions);
		self.register_tx(head).await
	}

	/// The signed parent must still own the spend in the canonical graph. Its
	/// inputs are already spent, so ordinary unspent-input admission does not apply.
	pub fn has_confirmed_replacement_inputs(&self, parent: Txid, psbt: &Psbt) -> bool {
		self.inner.get_tx(parent).is_some_and(|tx| !tx.chain_position.is_confirmed())
			&& psbt.unsigned_tx.input.iter().zip(&psbt.inputs).all(|(txin, input)| {
				let outpoint = txin.previous_output;
				let Some(prevout) = self.inner.tx_graph().get_txout(outpoint) else { return false };
				!self.is_outpoint_locked(outpoint) && self.inner.is_mine(prevout.script_pubkey.clone())
					&& input.witness_utxo.as_ref() == Some(prevout)
					&& self.inner.get_tx(outpoint.txid).is_some_and(|tx| tx.chain_position.is_confirmed())
			})
	}

	pub fn has_observed_descendant(&self, txid: Txid, output_count: usize) -> bool {
		(0..output_count).any(|vout| {
			!self.inner.tx_graph().outspends(OutPoint::new(txid, vout as u32)).is_empty()
		})
	}

	pub async fn sync(&mut self, chain: &ChainSource) -> anyhow::Result<()> {
		debug!("Starting wallet sync...");
		debug!("Starting balance: {}", self.inner.balance());
		trace!("Starting unconfirmed txs: {:?}", self.unconfirmed_txids().collect::<Vec<_>>());

		match chain.inner().as_ref() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { sync, .. } => {
				let prev_tip = self.inner.latest_checkpoint();
				self.inner_sync_bitcoind(sync, prev_tip).await?;
			},
			ChainSourceClient::Esplora(client) => {
				debug!("Syncing with esplora...");

				// Don't sync the entire transaction history of the wallet. We can safely filter out
				// anything deeply confirmed.
				let min_height = self.inner.latest_checkpoint()
					.height()
					.checked_sub(DEEPLY_CONFIRMED.to_u32())
					.unwrap_or(0);

				let request = self.inner.start_sync_with_revealed_spks_at(bark_runtime::timestamp_secs())
					.outpoints(self.list_unspent().iter().map(|o| o.outpoint))
					.txids(self.inner.transactions().filter_map(|tx| {
						let fresh = match tx.chain_position {
							ChainPosition::Unconfirmed { .. } => true,
							ChainPosition::Confirmed { anchor, .. } => {
								anchor.anchor_block().height >= min_height
							},
						};
						if fresh {
							Some(tx.tx_node.txid)
						} else {
							None
						}
					}));

				let mut update = client.sync(request, PARALLEL_REQS).await?;

				// Esplora's indexer runs behind the mempool: a tx broadcast
				// moments ago can still be absent from its response and BDK
				// will report it as evicted. Drop such evictions here so we
				// don't hand a freshly-spent UTXO back to coin selection
				// before the tx actually confirms; see ONCHAIN_EVICTION_GRACE_SECS.
				let now = bark_runtime::timestamp_secs();
				let recently_seen: HashSet<Txid> = self.inner.transactions()
					.filter_map(|tx| match tx.chain_position {
						ChainPosition::Unconfirmed { last_seen: Some(seen), .. }
							if now.saturating_sub(seen) < ONCHAIN_EVICTION_GRACE_SECS => {
							Some(tx.tx_node.txid)
						},
						_ => None,
					})
					.collect();
				update.tx_update.evicted_ats.retain(|(txid, _)| {
					if recently_seen.contains(txid) {
						debug!("Not evicting recently-seen tx {} still within grace period", txid);
						false
					} else {
						true
					}
				});

				self.inner.apply_update(update)?;
				self.persist().await?;
				debug!("Finished syncing with esplora");
			},
		}

		debug!("Current balance: {}", self.inner.balance());
		trace!("Current unconfirmed txs: {:?}", self.unconfirmed_txids().collect::<Vec<_>>());
		self.rebroadcast_txs(chain, bark_runtime::timestamp_secs()).await?;

		Ok(())
	}

	pub fn balance(&self) -> Balance {
		self.inner.balance()
	}

	/// Sum of confirmed UTXO effective values at `fee_rate`, matching BDK coin
	/// selection's deduction for the cost of adding each wallet input.
	pub fn confirmed_effective_balance(&self, fee_rate: FeeRate) -> Amount {
		self.inner.list_unspent()
			.filter(|output| output.chain_position.is_confirmed() && !self.is_outpoint_locked(output.outpoint))
			.filter_map(|output| {
				let satisfaction_weight = self.inner
					.public_descriptor(output.keychain)
					.max_weight_to_satisfy()
					.expect("wallet descriptor should be satisfiable");
				let input_weight = TxIn::default().segwit_weight()
					.checked_add(satisfaction_weight)
					.expect("input weight should fit");
				output.txout.value.checked_sub(fee_rate * input_weight)
			})
			.sum()
	}

	pub fn list_unspent(&self) -> Vec<LocalOutput> {
		self.inner.list_unspent().collect()
	}

	pub fn list_transactions(&self) -> Vec<Arc<Transaction>> {
		self.inner.transactions().map(|tx| tx.tx_node.tx).collect()
	}

	/// List every wallet transaction with fee, balance change, and confirmation.
	///
	/// Fees are `None` for txs whose foreign prevouts BDK has not indexed: see
	/// [`WalletTxInfo::onchain_fees`].
	pub fn list_transaction_infos(&self) -> anyhow::Result<Vec<WalletTxInfo>> {
		self.list_transaction_infos_page(usize::MAX, 0)
	}

	/// Select a bounded history page before fee/ownership enrichment.
	pub fn list_transaction_infos_page(&self, limit: usize, offset: usize) -> anyhow::Result<Vec<WalletTxInfo>> {
		let mut out = Vec::new();
		let mut transactions = self.inner.transactions().collect::<Vec<_>>();
		let timestamp = |position: &ChainPosition<bdk_wallet::chain::ConfirmationBlockTime>| match position {
			ChainPosition::Confirmed { anchor, .. } => anchor.confirmation_time,
			ChainPosition::Unconfirmed { last_seen, .. } => last_seen.unwrap_or(0),
		};
		transactions.sort_by_key(|tx| (std::cmp::Reverse(timestamp(&tx.chain_position)), tx.tx_node.txid));
		for canon in transactions.into_iter().skip(offset).take(limit) {
			let timestamp = timestamp(&canon.chain_position);
			let txid = canon.tx_node.txid;
			let tx = canon.tx_node.tx.clone();

			let confirmation = match canon.chain_position {
				ChainPosition::Confirmed { anchor, .. } => Some(anchor.block_id.into()),
				ChainPosition::Unconfirmed { .. } => None,
			};

			let (sent, received) = self.inner.sent_and_received(&tx);
			let balance_change = received.to_signed().context("received overflow")?
				- sent.to_signed().context("sent overflow")?;

			let onchain_fees = self.inner.calculate_fee(&tx).ok();

			// A P2A fee anchor is anyone-can-spend (BIP-431), so its spend
			// carries no signature: both witness and script_sig are empty.
			let is_cpfp = tx.input.iter()
				.any(|i| i.witness.is_empty() && i.script_sig.is_empty());

			out.push(WalletTxInfo {
				timestamp,
				txid,
				tx,
				onchain_fees,
				balance_change,
				confirmation,
				is_cpfp,
			});
		}
		Ok(out)
	}

	pub fn utxos(&self) -> Vec<Utxo> {
		self.list_unspent().into_iter().map(|o| Utxo::Local(o.into())).collect()
	}

	/// Sign a psbt. Wallet-graph application is deferred to
	/// [`Self::record_broadcast_tx`].
	async fn sign_psbt(&mut self, mut psbt: Psbt) -> anyhow::Result<Psbt> {
		#[allow(deprecated)]
		let opts = bdk_wallet::SignOptions {
			trust_witness_utxo: true,
			..Default::default()
		};
		let finalized = self.inner.sign_with_signers(&mut psbt, &self.signers.each_ref(), opts)
			.context("signing error")?;
		ensure!(finalized, "failed to succesfully sign the tx");
		Ok(psbt)
	}

	async fn record_broadcast_tx(&mut self, tx: Transaction) -> anyhow::Result<()> {
		self.inner.apply_unconfirmed_txs([(tx, bark_runtime::timestamp_secs())]);
		self.persist().await
	}

	pub async fn send(&mut self, chain: &ChainSource, dest: Address, amount: Amount, fee_rate: FeeRate
	)	-> anyhow::Result<Txid> {
		let psbt = self.prepare_tx(&[(dest, amount)], fee_rate).await?;
		let tx = self.sign_psbt(psbt).await?.extract_tx()?;
		let txid = tx.compute_txid();
		self.record_broadcast_tx(tx.clone()).await?;
		if let Err(e) = chain.broadcast_tx(&tx).await {
			warn!("broadcast for {txid} returned error, will retry on next sync: {e:#}");
		}
		Ok(txid)
	}

	pub async fn send_many(
		&mut self,
		chain: &ChainSource,
		destinations: &[(Address, Amount)],
		fee_rate: FeeRate,
	) -> anyhow::Result<Txid> {
		let pbst = self.prepare_tx(destinations, fee_rate).await?;
		let tx = self.sign_psbt(pbst).await?.extract_tx()?;
		let txid = tx.compute_txid();
		self.record_broadcast_tx(tx.clone()).await?;
		if let Err(e) = chain.broadcast_tx(&tx).await {
			warn!("broadcast for {txid} returned error, will retry on next sync: {e:#}");
		}
		Ok(txid)
	}


	pub async fn drain(
		&mut self,
		chain: &ChainSource,
		destination: Address,
		fee_rate: FeeRate,
	) -> anyhow::Result<Txid> {
		let psbt = self.prepare_drain_tx(destination, fee_rate).await?;
		let tx = self.sign_psbt(psbt).await?.extract_tx()?;
		let txid = tx.compute_txid();
		self.record_broadcast_tx(tx.clone()).await?;
		if let Err(e) = chain.broadcast_tx(&tx).await {
			warn!("broadcast for {txid} returned error, will retry on next sync: {e:#}");
		}
		Ok(txid)
	}

	pub fn build_tx(&mut self) -> TxBuilder<'_, DefaultCoinSelectionAlgorithm> {
		let excluded = self.inner.list_unspent()
			.filter(|u| !u.chain_position.is_confirmed() && self.unproven_board_txids.contains(&u.outpoint.txid))
			.map(|u| u.outpoint)
			.collect();
		let mut builder = self.inner.build_tx();
		builder.unspendable(excluded);
		builder
	}

	#[cfg(feature = "bitcoind-rpc")]
	async fn inner_sync_bitcoind(
		&mut self,
		bitcoind_sync: &bitcoin_ext::rpc::BitcoinRpcClient,
		prev_tip: CheckPoint,
	) -> anyhow::Result<()> {
		debug!("Syncing with bitcoind, starting at block height {}...", prev_tip.height());
		// `bdk_bitcoind_rpc::Emitter` is sync-only upstream. Run it on a
		// blocking thread and stream blocks back over a channel so we can
		// persist progress incrementally and yield to the runtime.
		// NB We pass start_height=0 so the Emitter never skips blocks.
		// Using prev_tip.height() would cause the Emitter to jump from the
		// agreement point directly to prev_tip on the new chain after a deep
		// reorg, producing a gap that BDK cannot merge.
		let sync_rpc = bitcoind_sync.clone();
		let prev_tip_clone = prev_tip.clone();
		// Materialize the unconfirmed-tx iterator before crossing the thread
		// boundary; bdk's iterator borrows wallet state and is not Send.
		let unconfirmed: Vec<_> = self.unconfirmed_txs().collect();
		let (block_tx, mut block_rx) =
			tokio::sync::mpsc::channel::<bdk_bitcoind_rpc::BlockEvent<bitcoin::Block>>(8);
		let (mempool_tx, mempool_rx) =
			tokio::sync::oneshot::channel::<bdk_bitcoind_rpc::MempoolEvent>();
		let emitter_handle = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
			let mut emitter = bdk_bitcoind_rpc::Emitter::new(
				&sync_rpc, prev_tip_clone, 0, unconfirmed,
			);
			while let Some(em) = emitter.next_block()? {
				if block_tx.blocking_send(em).is_err() {
					return Ok(());
				}
			}
			drop(block_tx);
			let _ = mempool_tx.send(emitter.mempool()?);
			Ok(())
		});

		let mut count = 0;
		while let Some(em) = block_rx.recv().await {
			self.inner.apply_block_connected_to(
				&em.block, em.block_height(), em.connected_to(),
			)?;
			count += 1;

			if count % 10_000 == 0 {
				self.persist().await?;
				info!("Synced until block height {}", em.block_height());
			}
		}
		emitter_handle.await.context("wallet sync blocking task panicked")??;

		if let Ok(mempool) = mempool_rx.await {
			let now = bark_runtime::timestamp_secs();
			let recently_seen: HashSet<Txid> = self.inner.transactions()
				.filter_map(|tx| match tx.chain_position {
					ChainPosition::Unconfirmed { last_seen: Some(seen), .. }
						if now.saturating_sub(seen) < ONCHAIN_EVICTION_GRACE_SECS => {
						Some(tx.tx_node.txid)
					},
					_ => None,
				})
				.collect();
			let evicted = mempool.evicted.into_iter().filter(|(txid, _)| {
				if recently_seen.contains(txid) {
					debug!("Not evicting recently-seen tx {} still within grace period", txid);
					false
				} else {
					true
				}
			});
			self.inner.apply_evicted_txs(evicted);
			self.inner.apply_unconfirmed_txs(mempool.update);
		}
		self.persist().await?;
		debug!("Finished syncing with bitcoind");

		Ok(())
	}

	async fn rebroadcast_txs(&mut self, chain: &ChainSource, sync_start: u64) -> anyhow::Result<Amount> {
		let balance = self.inner.balance();

		// Ultimately, let's try to rebroadcast all our unconfirmed txs.
		let transactions = self.inner.transactions().filter(|tx| {
			if self.journal_rebroadcast_exclusions.contains(&tx.tx_node.txid)
				|| self.unproven_board_txids.contains(&tx.tx_node.txid)
			{
				return false;
			}
			if let ChainPosition::Unconfirmed { last_seen, .. } = tx.chain_position {
				match last_seen {
					Some(last_seen) => last_seen < sync_start,
					None => true,
				}
			} else {
				false
			}
		}).collect::<Vec<_>>();

		let board_tip = if transactions.iter()
			.any(|tx| self.journal_board_expiries.contains_key(&tx.tx_node.txid))
		{
			chain.tip_ref_uncached().await.ok().map(|tip| tip.height)
		} else {
			None
		};
		for tx in transactions {
			if let Some(expiry) = self.journal_board_expiries.get(&tx.tx_node.txid)
				&& board_tip.is_none_or(|tip| tip >= *expiry)
			{
				continue;
			}
			if let Err(e) = chain.broadcast_tx(&tx.tx_node.tx).await {
				warn!("Error broadcasting tx {}: {}", tx.tx_node.txid, e);
			}
		}

		Ok(balance.total())
	}

	/// Search this finite range on both keychains without revealing empty addresses.
	/// `None` means this chain source cannot perform a script-range scan.
	pub async fn scan_address_range(
		&mut self,
		chain: &ChainSource,
		indices: std::ops::Range<u32>,
	) -> anyhow::Result<Option<u32>> {
		let chain_client = chain.inner();
		#[allow(irrefutable_let_patterns)]
		let ChainSourceClient::Esplora(client) = chain_client.as_ref() else {
			return Ok(None);
		};
		anyhow::ensure!(!indices.is_empty() && indices.len() <= 100, "invalid Bitcoin recovery window");
		let scripts = |keychain| indices.clone().map(|index| {
			(index, self.inner.peek_address(keychain, index).address.script_pubkey())
		}).collect::<Vec<_>>();
		let external = scripts(KeychainKind::External);
		let internal = scripts(KeychainKind::Internal);
		let window = external.iter().chain(&internal)
			.map(|(_, script)| script.clone()).collect::<HashSet<_>>();
		let request = self.inner.start_full_scan_at(bark_runtime::timestamp_secs())
			.spks_for_keychain(KeychainKind::External, external)
			.spks_for_keychain(KeychainKind::Internal, internal);
		let update = client.full_scan(request, indices.len() + 1, PARALLEL_REQS).await?;
		let found = update.tx_update.txs.iter().flat_map(|tx| &tx.output)
			.map(|output| &output.script_pubkey)
			.filter(|script| window.contains(*script))
			.collect::<HashSet<_>>().len() as u32;
		self.inner.apply_update(update)?;
		self.persist().await?;
		Ok(Some(found))
	}

	pub async fn initial_wallet_scan(
		&mut self,
		chain: &ChainSource,
		start_height: Option<BlockHeight>,
	) -> anyhow::Result<Amount> {
		#[cfg(not(feature = "bitcoind-rpc"))]
		let _ = start_height;
		info!("Starting initial wallet sync...");
		debug!("Starting balance: {}", self.inner.balance());

		match chain.inner().as_ref() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, sync } => {
				use bitcoind_async_client::traits::Reader;
				// Make sure we include the given start_height in the scan
				let height = start_height.unwrap_or(GENESIS_HEIGHT).saturating_sub(BlockDelta::new(1));
				let block_hash = rpc.get_block_hash(height.into()).await?;
				self.inner.set_checkpoint(height.into(), block_hash);
				self.inner_sync_bitcoind(sync, self.inner.latest_checkpoint()).await?;
			},
			// Esplora can't do a full scan from a given block height, so we can ignore start_height
			ChainSourceClient::Esplora(client) => {
				debug!("Starting full scan with esplora...");
				let request = self.inner.start_full_scan_at(bark_runtime::timestamp_secs());
				let update = client.full_scan(request, STOP_GAP, PARALLEL_REQS).await?;
				let needs_revealed_sync = self.inner.keychains().any(|(keychain, _)| {
					let last_scanned = update.last_active_indices.get(&keychain)
						.map_or(STOP_GAP as u32 - 1, |last| last.saturating_add(STOP_GAP as u32));
					self.inner.derivation_index(keychain).is_some_and(|revealed| revealed > last_scanned)
				});
				self.inner.apply_update(update)?;
				self.persist().await?;
				if needs_revealed_sync {
					// The seed scan stops at its first gap. Existing wallet files
					// may know issued addresses beyond it on either keychain.
					self.sync(chain).await?;
					return Ok(self.inner.balance().total());
				}
				debug!("Finished scanning with esplora");
			},
		}

		debug!("Current balance: {}", self.inner.balance());
		self.rebroadcast_txs(chain, bark_runtime::timestamp_secs()).await
	}


	async fn persist(&mut self) -> anyhow::Result<()> {
		if let Some(stage) = self.inner.staged() {
			self.db.store_bdk_wallet_changeset(&*stage).await?;
			let _ = self.inner.take_staged();
		}
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use super::*;

	use std::collections::HashSet;

	use bdk_wallet::chain::BlockId;
	use bdk_wallet::test_utils::{get_test_wpkh, insert_checkpoint, receive_output_in_latest_block};
	use bitcoin::{BlockHash, OutPoint};
	use bitcoin::hashes::Hash;

	/// A wallet with one confirmed UTXO per given amount.
	fn funded_wallet(amounts: &[Amount]) -> BdkWallet {
		let mut wallet = BdkWallet::create_single(get_test_wpkh())
			.network(Network::Regtest)
			.create_wallet_no_persist()
			.unwrap();
		insert_checkpoint(&mut wallet, BlockId { height: 1_000, hash: BlockHash::all_zeros() });
		for amount in amounts {
			receive_output_in_latest_block(&mut wallet, *amount);
		}
		wallet
	}

	#[cfg(feature = "sqlite")]
	#[tokio::test]
	async fn bip86_change_migration_preserves_legacy_graph_and_signers() {
		use crate::persist::sqlite::SqliteClient;

		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("bitcoin.sqlite");
		let key = "disposable-bip86-migration";
		let db = Arc::new(SqliteClient::open_with_key(&path, format!("pw:{key}")).unwrap());
		db.initialize_bdk_wallet().await.unwrap();
		let seed = [42; 64];
		let xpriv = bip32::Xpriv::new_master(Network::Regtest, &seed).unwrap();
		let external = bdk_wallet::template::Bip86(xpriv, KeychainKind::External);
		let mut legacy = BdkWallet::create_single(external.clone())
			.network(Network::Regtest)
			.create_wallet_no_persist()
			.unwrap();
		insert_checkpoint(
			&mut legacy,
			BlockId {
				height: 100,
				hash: BlockHash::from_byte_array([3; 32]),
			},
		);
		for amount in [50_000, 70_000, 90_000] {
			receive_output_in_latest_block(&mut legacy, Amount::from_sat(amount));
		}
		let external_address = legacy.reveal_next_address(KeychainKind::External);
		let other = BdkWallet::create_single(get_test_wpkh())
			.network(Network::Regtest)
			.create_wallet_no_persist()
			.unwrap();
		let recipient = other.peek_address(KeychainKind::External, 0).address;
		let mut builder = legacy.build_tx();
		builder.add_recipient(recipient.script_pubkey(), Amount::from_sat(10_000));
		builder.fee_rate(FeeRate::BROADCAST_MIN);
		let mut old_psbt = builder.finish().unwrap();
		let legacy_signers = legacy.build_signers(external).unwrap();
		assert!(legacy.sign_with_signers(&mut old_psbt, &[&legacy_signers], Default::default()).unwrap());
		let old_signed = old_psbt.extract_tx().unwrap();
		let old_change = old_signed
			.output
			.iter()
			.find(|out| out.script_pubkey != recipient.script_pubkey())
			.unwrap();
		assert_eq!(
			legacy
				.derivation_of_spk(old_change.script_pubkey.clone())
				.unwrap()
				.0,
			KeychainKind::External
		);
		let old_txid = old_signed.compute_txid();
		legacy.apply_unconfirmed_txs([(old_signed.clone(), bark_runtime::timestamp_secs())]);
		let locked = legacy
			.list_unspent()
			.find(|u| u.chain_position.is_confirmed())
			.unwrap()
			.outpoint;
		legacy.lock_outpoint(locked);
		db.store_bdk_wallet_changeset(&legacy.take_staged().unwrap())
			.await
			.unwrap();
		let before = db.initialize_bdk_wallet().await.unwrap();
		assert!(before.change_descriptor.is_none());

		assert!(
			OnchainWallet::load_or_create(Network::Regtest, [43; 64], db.clone())
				.await
				.is_err()
		);
		assert!(
			OnchainWallet::load_or_create(Network::Signet, seed, db.clone())
				.await
				.is_err()
		);
		let conn = rusqlite::Connection::open(&path).unwrap();
		conn.pragma_update(None, "key", key).unwrap();
		conn.execute_batch(
			"CREATE TRIGGER fail_descriptor_migration BEFORE UPDATE OF change_descriptor
			ON bdk_wallet WHEN NEW.change_descriptor IS NOT NULL
			BEGIN SELECT RAISE(ABORT, 'fixture migration failure'); END;",
		)
		.unwrap();
		assert!(
			OnchainWallet::load_or_create(Network::Regtest, seed, db.clone())
				.await
				.is_err()
		);
		assert_eq!(db.initialize_bdk_wallet().await.unwrap(), before);
		conn.execute_batch("DROP TRIGGER fail_descriptor_migration;")
			.unwrap();

		let mut wallet = OnchainWallet::load_or_create(Network::Regtest, seed, db.clone())
			.await
			.unwrap();
		let mut migrated = db.initialize_bdk_wallet().await.unwrap();
		assert!(migrated.change_descriptor.take().is_some());
		assert_eq!(
			migrated, before,
			"only the internal public descriptor may change"
		);
		assert_eq!(
			wallet
				.peek_address(KeychainKind::External, external_address.index)
				.address,
			external_address.address
		);
		assert_eq!(*wallet.get_tx(old_txid).unwrap().tx_node.tx, old_signed);
		assert!(wallet.is_outpoint_locked(locked));

		let expected_change = wallet
			.peek_address(KeychainKind::Internal, 0)
			.address
			.script_pubkey();
		let receive_index = wallet.derivation_index(KeychainKind::External);
		let waves = wallet.presign_p2a_cpfp_walk(&[vec![(
			p2a_parent(52), MakeCpfpFees::Effective(FeeRate::BROADCAST_MIN),
		)]], &[]).await.unwrap();
		assert_eq!(waves[0][0].0.output[0].script_pubkey, expected_change);
		assert_eq!(wallet.derivation_index(KeychainKind::Internal), Some(0));
		assert_eq!(wallet.derivation_index(KeychainKind::External), receive_index);
		let destinations = [(recipient.clone(), Amount::from_sat(12_000))];
		for _ in 0..51 {
			let proposal = wallet
				.prepare_tx_confirmed(&destinations, FeeRate::BROADCAST_MIN)
				.await
				.unwrap();
			assert!(
				proposal
					.unsigned_tx
					.output
					.iter()
					.any(|out| out.script_pubkey == expected_change)
			);
		}
		let proposal = wallet
			.prepare_tx_confirmed(&destinations, FeeRate::BROADCAST_MIN)
			.await
			.unwrap();
		let signed = wallet
			.finish_psbt(proposal)
			.await
			.unwrap()
			.extract_tx()
			.unwrap();
		assert!(wallet.get_tx(signed.compute_txid()).is_some());
		drop(wallet);
		let mut reopened = OnchainWallet::load_or_create(Network::Regtest, seed, db)
			.await
			.unwrap();
		assert_eq!(
			reopened.derivation_of_spk(expected_change),
			Some((KeychainKind::Internal, 0))
		);
		assert_eq!(reopened.derivation_index(KeychainKind::Internal), Some(0));
		assert!(reopened.is_outpoint_locked(locked));
		let change_outpoint = reopened
			.inner
			.list_unspent()
			.find(|output| output.keychain == KeychainKind::Internal)
			.unwrap()
			.outpoint;
		let mut builder = reopened.build_tx();
		builder.add_utxo(change_outpoint).unwrap();
		builder.manually_selected_only();
		builder.add_recipient(recipient.script_pubkey(), Amount::from_sat(5_000));
		let psbt = builder.finish().unwrap();
		assert!(reopened.sign_psbt(psbt).await.is_ok());

		let wrong = Arc::new(
			SqliteClient::open_with_key(dir.path().join("wrong.sqlite"), format!("pw:{key}"))
				.unwrap(),
		);
		wrong.initialize_bdk_wallet().await.unwrap();
		let wrong_xpriv = bip32::Xpriv::new_master(Network::Regtest, &[43; 64]).unwrap();
		let mut wrong_wallet = BdkWallet::create(
			bdk_wallet::template::Bip86(xpriv, KeychainKind::External),
			bdk_wallet::template::Bip86(wrong_xpriv, KeychainKind::Internal),
		)
		.network(Network::Regtest)
		.create_wallet_no_persist()
		.unwrap();
		wrong
			.store_bdk_wallet_changeset(&wrong_wallet.take_staged().unwrap())
			.await
			.unwrap();
		let mismatch = wrong.initialize_bdk_wallet().await.unwrap();
		assert!(
			OnchainWallet::load_or_create(Network::Regtest, seed, wrong.clone())
				.await
				.is_err()
		);
		assert_eq!(wrong.initialize_bdk_wallet().await.unwrap(), mismatch);
	}

	#[cfg(feature = "sqlite")]
	#[tokio::test]
	async fn confirmed_selection_excludes_pending_without_changing_prepare_tx() {
		use crate::persist::sqlite::{helpers::in_memory_db, SqliteClient};
		let (path, _connection) = in_memory_db();
		let mut wallet = OnchainWallet::load_or_create(
			Network::Regtest,
			[42; 64],
			Arc::new(SqliteClient::open(path).unwrap()),
		)
		.await
		.unwrap();
		insert_checkpoint(
			&mut wallet.inner,
			BlockId {
				height: 100,
				hash: BlockHash::from_byte_array([3; 32]),
			},
		);
		receive_output_in_latest_block(&mut wallet.inner, Amount::from_sat(100_000));
		let address = wallet.peek_address(KeychainKind::External, 0).address;
		let pending = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([77; 32]), 0),
				..Default::default()
			}],
			output: vec![TxOut {
				value: Amount::from_sat(10_120),
				script_pubkey: address.script_pubkey(),
			}],
		};
		let pending_id = pending.compute_txid();
		wallet.apply_unconfirmed_txs([(pending, 200)]);
		let destination = wallet.peek_address(KeychainKind::External, 10).address;
		let destinations = [(destination, Amount::from_sat(10_000))];
		let ordinary = wallet
			.prepare_tx(&destinations, FeeRate::BROADCAST_MIN)
			.await
			.unwrap();
		assert!(ordinary
			.unsigned_tx
			.input
			.iter()
			.any(|i| i.previous_output.txid == pending_id));
		let confirmed = wallet
			.prepare_tx_confirmed(&destinations, FeeRate::BROADCAST_MIN)
			.await
			.unwrap();
		assert!(confirmed
			.unsigned_tx
			.input
			.iter()
			.all(|i| i.previous_output.txid != pending_id));
		assert_eq!(confirmed.inputs.len(), 1);
	}

	/// A zero-fee v3 parent carrying a P2A fee anchor; `tag` makes its txid unique.
	fn p2a_parent(tag: u8) -> Transaction {
		Transaction {
			version: bitcoin::transaction::Version(3),
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
				..Default::default()
			}],
			output: vec![bitcoin_ext::fee::fee_anchor()],
		}
	}

	#[test]
	fn estimation_wallet_replicates_and_isolates() {
		let wallet = funded_wallet(&[Amount::from_sat(1_000), Amount::from_sat(1_001)]);
		let mut replica = WalletReplica::new(&wallet).unwrap();

		assert_eq!(wallet.balance(), replica.inner.balance());
		assert_eq!(
			wallet.list_unspent().map(|u| u.outpoint).collect::<Vec<_>>(),
			replica.inner.list_unspent().map(|u| u.outpoint).collect::<Vec<_>>(),
		);
		assert_eq!(
			wallet.next_derivation_index(KeychainKind::External),
			replica.inner.next_derivation_index(KeychainKind::External),
		);

		// The replica must sign with the original's keys, and mutating it must not leak into
		// the original wallet.
		let parent = p2a_parent(1);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(1).unwrap());
		let child = replica.inner.make_signed_p2a_cpfp(&parent, fees, &[&wallet.build_signers(get_test_wpkh()).unwrap()]).unwrap();
		assert_eq!(wallet.balance().confirmed, Amount::from_sat(2_001));
		assert!(wallet.get_tx(child.compute_txid()).is_none());
	}

	/// With a single-coin wallet, every CPFP child after the first can only be funded by the
	/// previous child's change: the walk must model that serial recycling.
	#[test]
	fn cpfp_walk_recycles_change_serially() {
		let wallet = funded_wallet(&[Amount::from_sat(50_000)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let parents = (1..=3).map(|tag| (p2a_parent(tag), fees)).collect::<Vec<_>>();

		let walk = WalletReplica::new(&wallet).unwrap().estimate_p2a_cpfp_walk(&parents, &[&wallet.build_signers(get_test_wpkh()).unwrap()]).unwrap();
		assert!(walk.shortfall.is_none());
		assert_eq!(walk.children.len(), 3);

		for (i, (child, fee)) in walk.children.iter().enumerate() {
			let anchor_point = parents[i].0.fee_anchor().unwrap().0;
			assert!(child.input.iter().any(|input| input.previous_output == anchor_point));
			assert_eq!(child.input.len(), 2, "anchor spend plus a single funding input");
			assert_eq!(child.output.len(), 1, "drain output only");
			// The parent is zero-fee, so the effective-rate child pays exactly the package fee.
			assert_eq!(*fee, fees.effective() * (parents[i].0.weight() + child.weight()));
			if i > 0 {
				let (prev_child, _) = &walk.children[i - 1];
				let prev_change = OutPoint::new(prev_child.compute_txid(), 0);
				assert!(
					child.input.iter().any(|input| input.previous_output == prev_change),
					"child {} must be funded by the previous child's change", i,
				);
				// Funded solely by the previous change, so the reported fee must be exactly
				// the value that change lost.
				assert_eq!(*fee, prev_child.output[0].value - child.output[0].value);
			}
		}

		// The walk runs against a replica; the wallet itself stays untouched.
		assert_eq!(wallet.balance().confirmed, Amount::from_sat(50_000));
		assert!(wallet.get_tx(walk.children[0].0.compute_txid()).is_none());
	}

	/// Whatever coins each child selects, no coin may fund two children: earlier estimation
	/// re-ran selection against the same unchanged wallet, double-counting the same UTXO.
	#[test]
	fn cpfp_walk_never_double_spends_across_children() {
		// NB identical amounts would produce identical funding txids and collapse into one UTXO.
		// No coin covers a ~1150-sat package fee plus non-dust change alone, so children have to
		// combine coins.
		let amounts = (0..5).map(|i| Amount::from_sat(1_000 + i)).collect::<Vec<_>>();
		let wallet = funded_wallet(&amounts);
		let original_coins = wallet.list_unspent()
			.map(|u| u.outpoint)
			.collect::<HashSet<_>>();
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(4).unwrap());
		let parents = (1..=2).map(|tag| (p2a_parent(tag), fees)).collect::<Vec<_>>();

		let walk = WalletReplica::new(&wallet).unwrap().estimate_p2a_cpfp_walk(&parents, &[&wallet.build_signers(get_test_wpkh()).unwrap()]).unwrap();
		assert!(walk.shortfall.is_none());
		assert_eq!(walk.children.len(), 2);

		let change_outputs = walk.children.iter()
			.map(|(child, _)| OutPoint::new(child.compute_txid(), 0))
			.collect::<HashSet<_>>();
		let mut spent = HashSet::new();
		for ((child, _), (parent, _)) in walk.children.iter().zip(&parents) {
			let anchor_point = parent.fee_anchor().unwrap().0;
			for input in &child.input {
				if input.previous_output == anchor_point {
					continue;
				}
				let coin = input.previous_output;
				assert!(
					original_coins.contains(&coin) || change_outputs.contains(&coin),
					"funding input {} must be a wallet coin or an earlier child's change", coin,
				);
				assert!(spent.insert(coin), "coin {} funds two children", coin);
			}
		}
	}

	#[test]
	fn cpfp_walk_reports_shortfall() {
		// 3000 sats fund the first ~2200-sat package but its change can't fund the second.
		let wallet = funded_wallet(&[Amount::from_sat(3_000)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let parents = (1..=2).map(|tag| (p2a_parent(tag), fees)).collect::<Vec<_>>();

		let walk = WalletReplica::new(&wallet).unwrap().estimate_p2a_cpfp_walk(&parents, &[&wallet.build_signers(get_test_wpkh()).unwrap()]).unwrap();
		assert_eq!(walk.children.len(), 1);
		let (first_child, first_fee) = &walk.children[0];
		// The single coin funds the first child entirely, so wallet value splits exactly into
		// the reported fee and the change.
		assert_eq!(*first_fee + first_child.output[0].value, Amount::from_sat(3_000));
		let shortfall = walk.shortfall.expect("second bump must exceed the remaining change");
		assert!(shortfall.needed > shortfall.available);
		assert_eq!(shortfall.available, first_child.output[0].value);
	}
	#[test]
	fn cpfp_walk_never_uses_pending_funding_as_confirmed() {
		let mut wallet = funded_wallet(&[]);
		let address = wallet.reveal_next_address(KeychainKind::External).address;
		let tx = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn { previous_output: OutPoint::new(Txid::from_byte_array([99;32]), 0), ..Default::default() }],
			output: vec![TxOut { value: Amount::from_sat(100_000), script_pubkey: address.script_pubkey() }],
		};
		wallet.apply_unconfirmed_txs([(tx, 1)]);
		assert_eq!(wallet.balance().confirmed, Amount::ZERO);
		assert!(wallet.balance().total() > Amount::ZERO);
		let walk = WalletReplica::new(&wallet).unwrap().estimate_p2a_cpfp_walk(&[
			(p2a_parent(1), MakeCpfpFees::Effective(FeeRate::BROADCAST_MIN)),
		], &[&wallet.build_signers(get_test_wpkh()).unwrap()]).unwrap();
		assert!(walk.children.is_empty());
		assert!(walk.shortfall.is_some());
	}

}

#[cfg(test)]
mod presign_tests {
	use super::*;

	use std::collections::HashSet;

	use bdk_wallet::chain::BlockId;
	use bdk_wallet::test_utils::{
		get_test_tr_single_sig_xprv, get_test_wpkh, insert_checkpoint, insert_tx,
		receive_output_in_latest_block,
	};
	use bitcoin::{BlockHash, OutPoint};
	use bitcoin::hashes::Hash;

	/// A wallet with one confirmed UTXO per given amount, and its signers.
	fn funded_wallet(amounts: &[Amount]) -> (BdkWallet, SignersContainer) {
		let mut wallet = BdkWallet::create_single(get_test_wpkh())
			.network(Network::Regtest)
			.create_wallet_no_persist()
			.unwrap();
		insert_checkpoint(&mut wallet, BlockId { height: 1_000, hash: BlockHash::all_zeros() });
		for amount in amounts {
			receive_output_in_latest_block(&mut wallet, *amount);
		}
		let signers = wallet.build_signers(get_test_wpkh()).unwrap();
		(wallet, signers)
	}

	/// A zero-fee v3 parent spending the given prevout, carrying a P2A fee anchor.
	fn p2a_parent_spending(prev: OutPoint) -> Transaction {
		Transaction {
			version: bitcoin::transaction::Version(3),
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn { previous_output: prev, ..Default::default() }],
			output: vec![bitcoin_ext::fee::fee_anchor()],
		}
	}

	/// A zero-fee v3 parent carrying a P2A fee anchor; `tag` makes its txid unique.
	fn p2a_parent(tag: u8) -> Transaction {
		p2a_parent_spending(OutPoint::new(Txid::from_byte_array([tag; 32]), 0))
	}

	#[test]
	fn wallet_replica_replicates_and_isolates() {
		let (wallet, signers) = funded_wallet(&[Amount::from_sat(1_000), Amount::from_sat(1_001)]);
		let mut replica = WalletReplica::new(&wallet).unwrap();

		assert_eq!(wallet.balance(), replica.inner.balance());
		assert_eq!(
			wallet.list_unspent().map(|u| u.outpoint).collect::<Vec<_>>(),
			replica.inner.list_unspent().map(|u| u.outpoint).collect::<Vec<_>>(),
		);
		assert_eq!(
			wallet.next_derivation_index(KeychainKind::External),
			replica.inner.next_derivation_index(KeychainKind::External),
		);

		// Mutating the replica must not leak into the original wallet.
		let parent = p2a_parent(1);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(1).unwrap());
		let child = replica.inner.make_signed_p2a_cpfp(&parent, fees, &[&signers]).unwrap();
		assert_eq!(wallet.balance().confirmed, Amount::from_sat(2_001));
		assert!(wallet.get_tx(child.compute_txid()).is_none());
	}

	/// With a single-coin wallet, every CPFP child after the first can only be funded by the
	/// previous child's change: the walk must model that serial recycling.
	#[test]
	fn cpfp_walk_recycles_change_serially() {
		let (wallet, signers) = funded_wallet(&[Amount::from_sat(50_000)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let parents = (1..=3).map(|tag| (p2a_parent(tag), fees)).collect::<Vec<_>>();

		let waves = WalletReplica::new(&wallet).unwrap()
			.sign_p2a_cpfp_walk(&[parents.clone()], &[], &[&signers]).unwrap();
		// One exit advances one package per wave.
		assert!(waves.iter().all(|wave| wave.len() == 1), "{:?}", waves);
		let children = waves.into_iter().flatten().collect::<Vec<_>>();
		assert_eq!(children.len(), 3);

		for (i, (child, fee)) in children.iter().enumerate() {
			let anchor_point = parents[i].0.fee_anchor().unwrap().0;
			assert!(child.input.iter().any(|input| input.previous_output == anchor_point));
			assert_eq!(child.input.len(), 2, "anchor spend plus a single funding input");
			assert_eq!(child.output.len(), 1, "drain output only");
			// The parent is zero-fee, so the effective-rate child pays exactly the package fee.
			assert_eq!(*fee, fees.effective() * (parents[i].0.weight() + child.weight()));
			if i > 0 {
				let (prev_child, _) = &children[i - 1];
				let prev_change = OutPoint::new(prev_child.compute_txid(), 0);
				assert!(
					child.input.iter().any(|input| input.previous_output == prev_change),
					"child {} must be funded by the previous child's change", i,
				);
				// Funded solely by the previous change, so the reported fee must be exactly
				// the value that change lost.
				assert_eq!(*fee, prev_child.output[0].value - child.output[0].value);
			}
		}

		// The walk runs against a replica; the wallet itself stays untouched.
		assert_eq!(wallet.balance().confirmed, Amount::from_sat(50_000));
		assert!(wallet.get_tx(children[0].0.compute_txid()).is_none());
	}

	/// Whatever coins each child selects, no coin may fund two children: earlier estimation
	/// re-ran selection against the same unchanged wallet, double-counting the same UTXO.
	#[test]
	fn cpfp_walk_never_double_spends_across_children() {
		// NB identical amounts would produce identical funding txids and collapse into one UTXO.
		// No coin covers a ~1150-sat package fee plus non-dust change alone, so children have to
		// combine coins.
		let amounts = (0..5).map(|i| Amount::from_sat(1_000 + i)).collect::<Vec<_>>();
		let (wallet, signers) = funded_wallet(&amounts);
		let original_coins = wallet.list_unspent()
			.map(|u| u.outpoint)
			.collect::<HashSet<_>>();
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(4).unwrap());
		let parents = (1..=2).map(|tag| (p2a_parent(tag), fees)).collect::<Vec<_>>();

		let waves = WalletReplica::new(&wallet).unwrap()
			.sign_p2a_cpfp_walk(&[parents.clone()], &[], &[&signers]).unwrap();
		let children = waves.into_iter().flatten().collect::<Vec<_>>();
		assert_eq!(children.len(), 2);

		let change_outputs = children.iter()
			.map(|(child, _)| OutPoint::new(child.compute_txid(), 0))
			.collect::<HashSet<_>>();
		let mut spent = HashSet::new();
		for ((child, _), (parent, _)) in children.iter().zip(&parents) {
			let anchor_point = parent.fee_anchor().unwrap().0;
			for input in &child.input {
				if input.previous_output == anchor_point {
					continue;
				}
				let coin = input.previous_output;
				assert!(
					original_coins.contains(&coin) || change_outputs.contains(&coin),
					"funding input {} must be a wallet coin or an earlier child's change", coin,
				);
				assert!(spent.insert(coin), "coin {} funds two children", coin);
			}
		}
	}

	#[test]
	fn cpfp_walk_signs_leading_run_when_funds_run_out() {
		// 3000 sats fund the first ~2200-sat package but its change can't fund the second.
		let (wallet, signers) = funded_wallet(&[Amount::from_sat(3_000)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let parents = (1..=2).map(|tag| (p2a_parent(tag), fees)).collect::<Vec<_>>();

		let waves = WalletReplica::new(&wallet).unwrap()
			.sign_p2a_cpfp_walk(&[parents], &[], &[&signers]).unwrap();
		let children = waves.into_iter().flatten().collect::<Vec<_>>();
		assert_eq!(children.len(), 1, "only the first package is fundable");
		let (first_child, first_fee) = &children[0];
		// The single coin funds the first child entirely, so wallet value splits exactly into
		// the reported fee and the change.
		assert_eq!(*first_fee + first_child.output[0].value, Amount::from_sat(3_000));
	}

	/// Two exits with their own confirmed UTXOs advance in the same wave, funded disjointly:
	/// unconfirmed wave siblings are unselectable, so BDK cannot cross-fund them.
	#[test]
	fn cpfp_walk_funds_exits_concurrently() {
		let (wallet, signers) = funded_wallet(&[Amount::from_sat(50_000), Amount::from_sat(50_001)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let exits = (1..=2).map(|tag| vec![(p2a_parent(tag), fees)]).collect::<Vec<_>>();

		let waves = WalletReplica::new(&wallet).unwrap().sign_p2a_cpfp_walk(&exits, &[], &[&signers]).unwrap();
		assert_eq!(waves.len(), 1, "{:?}", waves);
		assert_eq!(waves[0].len(), 2);

		let funding = |child: &Transaction, exit: usize| child.input.iter()
			.map(|input| input.previous_output)
			.filter(|point| *point != exits[exit][0].0.fee_anchor().unwrap().0)
			.collect::<HashSet<_>>();
		let first = funding(&waves[0][0].0, 0);
		let second = funding(&waves[0][1].0, 1);
		assert!(first.is_disjoint(&second), "{:?} vs {:?}", first, second);
	}

	/// With a single UTXO, a second exit waits a wave and then funds itself from the first
	/// exit's change, which has confirmed by then.
	#[test]
	fn cpfp_walk_chains_onto_other_exit_change_when_utxos_run_out() {
		let (wallet, signers) = funded_wallet(&[Amount::from_sat(50_000)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let exits = (1..=2).map(|tag| vec![(p2a_parent(tag), fees)]).collect::<Vec<_>>();

		let waves = WalletReplica::new(&wallet).unwrap().sign_p2a_cpfp_walk(&exits, &[], &[&signers]).unwrap();
		assert_eq!(waves.len(), 2, "{:?}", waves);
		assert_eq!(waves[0].len(), 1);
		assert_eq!(waves[1].len(), 1);

		let first_change = OutPoint::new(waves[0][0].0.compute_txid(), 0);
		assert!(
			waves[1][0].0.input.iter().any(|input| input.previous_output == first_change),
			"second exit's child must be funded by the first child's change",
		);
	}

	/// An exit transaction spending another exit's still-unsigned transaction cannot broadcast
	/// before it confirms, so its package must land in a later wave no matter the funds.
	#[test]
	fn cpfp_walk_gates_shared_ancestry() {
		let (wallet, signers) = funded_wallet(&[Amount::from_sat(50_000), Amount::from_sat(50_001)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let shared = p2a_parent(1);
		// Both exits descend from `shared`, which is listed under the first exit only.
		let own_a = p2a_parent_spending(OutPoint::new(shared.compute_txid(), 1));
		let own_b = p2a_parent_spending(OutPoint::new(shared.compute_txid(), 2));
		let exits = vec![
			vec![(shared, fees), (own_a.clone(), fees)],
			vec![(own_b.clone(), fees)],
		];

		let waves = WalletReplica::new(&wallet).unwrap().sign_p2a_cpfp_walk(&exits, &[], &[&signers]).unwrap();
		assert_eq!(waves.len(), 2, "{:?}", waves);
		assert_eq!(waves[0].len(), 1, "only the shared prefix can broadcast first");
		// Once the prefix confirmed, both descendants advance in the same wave.
		assert_eq!(waves[1].len(), 2);
		let anchors = waves[1].iter().flat_map(|(child, _)| &child.input)
			.map(|input| input.previous_output)
			.collect::<HashSet<_>>();
		assert!(anchors.contains(&own_a.fee_anchor().unwrap().0));
		assert!(anchors.contains(&own_b.fee_anchor().unwrap().0));
	}

	/// A relayed parent gates its dependents until the second wave.
	#[test]
	fn cpfp_walk_gates_relayed_parents() {
		let (wallet, signers) = funded_wallet(&[Amount::from_sat(50_000), Amount::from_sat(50_001)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let relayed = p2a_parent(1);
		let dependent = p2a_parent_spending(OutPoint::new(relayed.compute_txid(), 1));
		let independent = p2a_parent(2);
		let relayed = [relayed.compute_txid()];

		let exits = vec![vec![(dependent.clone(), fees)], vec![(independent.clone(), fees)]];
		let waves = WalletReplica::new(&wallet).unwrap()
			.sign_p2a_cpfp_walk(&exits, &relayed, &[&signers]).unwrap();
		assert_eq!(waves.len(), 2, "{:?}", waves);
		let anchor_of = |wave: &[(Transaction, Amount)]| wave.iter()
			.flat_map(|(child, _)| &child.input)
			.map(|input| input.previous_output)
			.collect::<HashSet<_>>();
		assert_eq!(waves[0].len(), 1);
		assert!(anchor_of(&waves[0]).contains(&independent.fee_anchor().unwrap().0));
		assert_eq!(waves[1].len(), 1);
		assert!(anchor_of(&waves[1]).contains(&dependent.fee_anchor().unwrap().0));

		// Nothing else to sign: the first wave is empty.
		let waves = WalletReplica::new(&wallet).unwrap()
			.sign_p2a_cpfp_walk(&[vec![(dependent, fees)]], &relayed, &[&signers]).unwrap();
		assert_eq!(waves.len(), 2, "{:?}", waves);
		assert!(waves[0].is_empty());
		assert_eq!(waves[1].len(), 1);

		// Nothing to sign: no waves.
		let waves = WalletReplica::new(&wallet).unwrap()
			.sign_p2a_cpfp_walk(&[], &relayed, &[&signers]).unwrap();
		assert!(waves.is_empty(), "{:?}", waves);
	}

	/// A derivable single-keychain wallet (the real onchain wallet's shape) with one confirmed
	/// UTXO per given amount, and its signers.
	fn derivable_wallet(amounts: &[Amount]) -> (BdkWallet, SignersContainer) {
		let mut wallet = BdkWallet::create_single(get_test_tr_single_sig_xprv())
			.network(Network::Regtest)
			.create_wallet_no_persist()
			.unwrap();
		insert_checkpoint(&mut wallet, BlockId { height: 1_000, hash: BlockHash::all_zeros() });
		for amount in amounts {
			receive_output_in_latest_block(&mut wallet, *amount);
		}
		let signers = wallet.build_signers(get_test_tr_single_sig_xprv()).unwrap();
		(wallet, signers)
	}

	/// The replica must report the change index it derived, so presigning can reveal the real
	/// wallet up to it, and must leave the real wallet's own derivation state untouched.
	#[test]
	fn cpfp_walk_reports_change_index() {
		let (wallet, signers) = derivable_wallet(&[Amount::from_sat(50_000)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let parents = (1..=3).map(|tag| (p2a_parent(tag), fees)).collect::<Vec<_>>();

		let next = wallet.next_derivation_index(KEYCHAIN);
		let mut replica = WalletReplica::new(&wallet).unwrap();
		let children = replica.sign_p2a_cpfp_walk(&[parents.clone()], &[], &[&signers]).unwrap()
			.into_iter().flatten().collect::<Vec<_>>();
		assert_eq!(children.len(), 3);

		// One fresh change address per child, derived in order past the wallet's tip.
		assert_eq!(replica.revealed_change_index(), Some(next + 2));
		for (i, (child, _)) in children.iter().enumerate() {
			assert_eq!(
				child.output[0].script_pubkey,
				wallet.peek_address(KEYCHAIN, next + i as u32).address.script_pubkey(),
			);
		}
		assert_eq!(wallet.next_derivation_index(KEYCHAIN), next);
	}

	/// Revealing the walk's change indices must never leave a gap a recovery full scan could stop
	/// short of: change allocation takes the lowest unused index, so revealed-but-unbroadcast
	/// indices get reused rather than skipped, and a broadcast chain uses every revealed index.
	#[test]
	fn revealed_walk_change_leaves_no_address_gap() {
		let (mut wallet, signers) = derivable_wallet(&[Amount::from_sat(50_000)]);
		let fees = MakeCpfpFees::Effective(FeeRate::from_sat_per_vb(10).unwrap());
		let parents = (1..=3).map(|tag| (p2a_parent(tag), fees)).collect::<Vec<_>>();

		let mut replica = WalletReplica::new(&wallet).unwrap();
		let children = replica.sign_p2a_cpfp_walk(&[parents.clone()], &[], &[&signers]).unwrap()
			.into_iter().flatten().collect::<Vec<_>>();
		let change_index = replica.revealed_change_index().unwrap();
		let _ = wallet.reveal_addresses_to(KEYCHAIN, change_index).last();
		assert_eq!(wallet.next_derivation_index(KEYCHAIN), change_index + 1);

		// The allocator still points at the first revealed-unused index, so ordinary wallet
		// activity fills the presign indices before consuming new ones.
		assert_eq!(
			wallet.next_unused_address(KEYCHAIN).address.script_pubkey(),
			children[0].0.output[0].script_pubkey,
		);

		// A repeat walk re-derives the same addresses: an un-broadcast chain never consumes
		// more than one chain's worth of address space, no matter how often it is re-signed.
		let mut repeat_replica = WalletReplica::new(&wallet).unwrap();
		let repeat = repeat_replica.sign_p2a_cpfp_walk(&[parents.clone()], &[], &[&signers]).unwrap()
			.into_iter().flatten().collect::<Vec<_>>();
		assert_eq!(repeat_replica.revealed_change_index(), Some(change_index));
		let change_spks = |children: &[(Transaction, Amount)]| children.iter()
			.map(|(child, _)| child.output[0].script_pubkey.clone())
			.collect::<Vec<_>>();
		assert_eq!(change_spks(&repeat), change_spks(&children));

		// Once the chain is onchain, the used run is contiguous: no gap for a full scan.
		for (child, _) in &children {
			insert_tx(&mut wallet, child.clone());
		}
		assert_eq!(wallet.list_unused_addresses(KEYCHAIN).count(), 0);
		assert_eq!(wallet.next_unused_address(KEYCHAIN).index, change_index + 1);
	}
}
