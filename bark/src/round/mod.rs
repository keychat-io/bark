//!
//! Round State Machine
//!

mod availability;
mod recovery;
pub use recovery::ForceExitPreview;
pub use availability::{RoundSpendSnapshot, RoundSpendableBalance};

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::iter;
use std::borrow::Cow;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use ark::vtxo::{TransitionKind, VtxoValidationError};
use bdk_esplora::esplora_client::Amount;
use bip39::rand;
use bitcoin::{OutPoint, SignedAmount, Transaction, Txid};
use bitcoin::consensus::encode::{deserialize, serialize_hex};
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::key::Keypair;
use bitcoin::secp256k1::schnorr;
use futures::future::join_all;
use futures::{Stream, StreamExt};
use log::{debug, error, info, trace, warn};

use ark::{ArkInfo, ProtocolEncoding, SignedVtxoRequest, Vtxo, VtxoId, VtxoRequest};
use ark::vtxo::{Full, PubkeyVtxoPolicy, VtxoPolicy};
use ark::attestations::{
	DelegatedRoundParticipationAttestation, ForfeitNoncesAttestation, RoundAttemptAttestation, RoundParticipationStatusAttestation,
};
use ark::fees::FeeValidationError;
use ark::forfeit::HashLockedForfeitBundle;
use ark::musig::{self, PublicNonce, SecretNonce};
use ark::rounds::{RoundAttempt, RoundEvent, RoundFinished, RoundSeq, ROUND_TX_VTXO_TREE_VOUT};
use ark::tree::signed::{LeafVtxoCosignContext, UnlockHash, VtxoTreeSpec};
use bitcoin_ext::{BlockDelta, BlockHeight, TxStatus};
use server_rpc::{
	protos, ServerConnection, TryFromBytes, MAX_NB_FORFEIT_NONCE_IDS,
};

use crate::import::ImportVtxoArgs;
use crate::movement::manager::OnDropStatus;
use crate::{Wallet, WalletVtxo, SECP, SUBSCRIBE_REQUEST_TIMEOUT};
use crate::movement::{MovementId, MovementStatus};
use crate::movement::update::MovementUpdate;
use crate::persist::models::{RoundStateId, StoredRoundState, Unlocked};
use crate::subsystem::{RoundMovement, Subsystem};
use crate::vtxo::{validate_vtxo_tree_params, VtxoLockHolder, VtxoStateKind, VtxoState};

/// How long [`Wallet::lock_wait_round_state`] waits for a contended
/// round lock before giving up. Long enough to outlast a normal round.
const ROUND_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Blocks by which we let a round's VTXO expiry fall short of the full
/// advertised lifetime when doing interactive rounds.
const VTXO_EXPIRY_HEIGHT_BUFFER: BlockDelta = BlockDelta::new(6);

/// The most a recovered delegated round participation may lose to fees,
/// in percent of its input value. A hard-coded bound: the wallet that
/// created the participation is gone, so this is the only thing standing
/// between a recovered wallet and a server claiming excessive fees.
const MAX_RECOVERED_PARTICIPATION_FEE_PERCENT: u64 = 5;


/// Struct to communicate your specific participation for an Ark round.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoundParticipation {
	#[serde(with = "ark::encode::serde::vec")]
	pub inputs: Vec<Vtxo<Full>>,
	/// The output VTXOs that we request in the round,
	/// including change
	pub outputs: Vec<VtxoRequest>,
	/// Optional mailbox identifier for round completion notification
	#[serde(default, skip_serializing_if = "Option::is_none", with = "ark::encode::serde::opt")]
	pub unblinded_mailbox_id: Option<ark::mailbox::MailboxIdentifier>,
}

impl RoundParticipation {
	/// Total value of the input VTXOs
	///
	/// `None` on overflow: the amounts can come from an untrusted server.
	pub fn total_in(&self) -> Option<Amount> {
		self.inputs.iter().try_fold(Amount::ZERO, |acc, i| acc.checked_add(i.amount()))
	}

	/// Total value of the requested output VTXOs
	///
	/// `None` on overflow: the amounts can come from an untrusted server.
	pub fn total_out(&self) -> Option<Amount> {
		self.outputs.iter().try_fold(Amount::ZERO, |acc, r| acc.checked_add(r.amount))
	}

	pub fn to_movement_update(&self) -> anyhow::Result<MovementUpdate> {
		let input_amount = self.total_in().context("input value overflow")?;
		let output_amount = self.total_out().context("output value overflow")?;
		let fee = input_amount - output_amount;
		Ok(MovementUpdate::new()
			.consumed_vtxos(&self.inputs)
			.intended_balance(SignedAmount::ZERO)
			.effective_balance( - fee.to_signed()?)
			.fee(fee)
		)
	}
}

#[derive(Debug, Clone)]
pub enum RoundStatus {
	/// The round was successful and is fully confirmed
	Confirmed {
		funding_txid: Txid,
	},
	/// Round successful but not fully confirmed
	Unconfirmed {
		funding_txid: Txid,
	},
	/// Round didn't finish yet
	Pending,
	/// The round failed
	Failed {
		error: String,
	},
	/// User canceled the round
	Canceled,
}

impl RoundStatus {
	/// Whether this is the final state and it won't change anymore
	pub fn is_final(&self) -> bool {
		match self {
			Self::Confirmed { .. } => true,
			Self::Unconfirmed { .. } => false,
			Self::Pending => false,
			Self::Failed { .. } => true,
			Self::Canceled => true,
		}
	}

	/// Whether it looks like the round succeeded
	pub fn is_success(&self) -> bool {
		match self {
			Self::Confirmed { .. } => true,
			Self::Unconfirmed { .. } => true,
			Self::Pending => false,
			Self::Failed { .. } => false,
			Self::Canceled => false,
		}
	}
}

/// Type enum of [RoundFlowState].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoundFlowKind {
	/// Delegated participation waiting for its round
	DelegatedPending,
	/// Interactive participation waiting for its round
	Pending,
	/// The interactive part is being played out with the server
	Ongoing,
	/// The round finished and we are waiting for its funding tx to confirm
	AwaitingConfirmations,
	/// The participation failed
	Failed,
	/// The user canceled the participation
	Canceled,
}

impl fmt::Display for RoundFlowKind {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::DelegatedPending => f.write_str("delegated-pending"),
			Self::Pending => f.write_str("pending"),
			Self::Ongoing => f.write_str("ongoing"),
			Self::AwaitingConfirmations => f.write_str("awaiting-confirmations"),
			Self::Failed => f.write_str("failed"),
			Self::Canceled => f.write_str("canceled"),
		}
	}
}

/// State of the progress of a round participation
///
/// An instance of this struct is kept all the way from the intention of joining
/// the next round, until either the round fully confirms or it fails and we are
/// sure it won't have any effect on our wallet.
///
/// As soon as we have signed forfeit txs for the round, we keep track of this
/// round attempt until we see another attempt we participated in confirm or
/// we gain confidence that the failed attempt will never confirm.
#[derive(Clone)]
pub struct RoundState {
	/// Explicit new-format proof of an accepted, unissued scheduled participation.
	/// Legacy and ambiguous submissions default to false.
	pub(crate) scheduled_waiting: bool,

	/// Round is fully done
	pub(crate) done: bool,

	/// Our participation in this round
	pub(crate) participation: RoundParticipation,

	/// The flow of the round in case it is still ongoing with the server
	pub(crate) flow: RoundFlowState,

	/// The new output vtxos of this round participation
	///
	/// Once the round is issued, we fill this with the uncompleted VTXOs, then
	/// have their leaves cosigned and complete them with the unlock preimage.
	pub(crate) new_vtxos: Vec<Vtxo<Full>>,

	/// Whether we may have sent our forfeit signatures to the server
	///
	/// This is stored together with the cosigned [RoundState::new_vtxos]
	/// before the forfeits go out, so that we can claim the new VTXOs with the
	/// preimage the server reveals when it claims our inputs.
	///
	/// If the server refuses to reveal the preimage, we will be forced to exit.
	//TODO(stevenroose) implement exit when this is true and we can't make progress
	// probably based on the input vtxos becoming close to expiry
	pub(crate) sent_forfeit_sigs: bool,

	/// The ID of the [Movement] associated with this round
	pub(crate) movement_id: Option<MovementId>,
}

impl RoundState {
	fn new_interactive(
		participation: RoundParticipation,
		movement_id: Option<MovementId>,
	) -> Self {
		Self {
			scheduled_waiting: false,
			participation,
			movement_id,
			flow: RoundFlowState::InteractivePending,
			new_vtxos: Vec::new(),
			sent_forfeit_sigs: false,
			done: false,
		}
	}

	fn new_delegated(
		participation: RoundParticipation,
		unlock_hash: UnlockHash,
		scheduled_height: Option<BlockHeight>,
		movement_id: Option<MovementId>,
	) -> Self {
		Self {
			scheduled_waiting: false,
			participation,
			movement_id,
			flow: RoundFlowState::NonInteractivePending { unlock_hash, scheduled_height },
			new_vtxos: Vec::new(),
			sent_forfeit_sigs: false,
			done: false,
		}
	}

	/// A newly accepted future participation can wait without reserving payment
	/// inputs. A height alone never grants this permission to legacy records.
	pub fn is_scheduled_waiting(&self) -> bool {
		self.has_unlocked_delegated_inputs() && self.movement_id.is_some()
			&& self.scheduled_height().is_some()
	}

	fn has_unlocked_delegated_inputs(&self) -> bool {
		self.scheduled_waiting && !self.done && !self.sent_forfeit_sigs
			&& !self.participation.inputs.is_empty() && self.new_vtxos.is_empty()
			&& matches!(self.flow, RoundFlowState::NonInteractivePending { .. })
	}

	/// Our participation in this round
	pub fn participation(&self) -> &RoundParticipation {
		&self.participation
	}

	/// The movement owned by this persisted round, if one was created.
	pub fn movement_id(&self) -> Option<MovementId> {
		self.movement_id
	}

	/// The lifecycle phase this participation is in
	pub fn flow_kind(&self) -> RoundFlowKind {
		match self.flow {
			RoundFlowState::NonInteractivePending { .. } | RoundFlowState::Redelegating { .. } => RoundFlowKind::DelegatedPending,
			RoundFlowState::InteractivePending => RoundFlowKind::Pending,
			RoundFlowState::InteractiveOngoing { .. } => RoundFlowKind::Ongoing,
			RoundFlowState::Finished { .. } => RoundFlowKind::AwaitingConfirmations,
			RoundFlowState::Failed { .. } => RoundFlowKind::Failed,
			RoundFlowState::Canceled => RoundFlowKind::Canceled,
		}
	}

	/// The block height a delegated participation is scheduled for, if any
	pub fn scheduled_height(&self) -> Option<BlockHeight> {
		match self.flow {
			RoundFlowState::NonInteractivePending { scheduled_height, .. } | RoundFlowState::Redelegating { scheduled_height } => scheduled_height,
			_ => None,
		}
	}

	/// the unlock hash if already known
	pub fn unlock_hash(&self) -> Option<UnlockHash> {
		match self.flow {
			RoundFlowState::NonInteractivePending { unlock_hash, .. } => Some(unlock_hash),
			RoundFlowState::InteractivePending | RoundFlowState::Redelegating { .. } => None,
			RoundFlowState::InteractiveOngoing { .. } => None,
			RoundFlowState::Failed { .. } => None,
			RoundFlowState::Canceled => None,
			RoundFlowState::Finished { unlock_hash, .. } => Some(unlock_hash),
		}
	}

	pub fn funding_tx(&self) -> Option<&Transaction> {
		match self.flow {
			RoundFlowState::NonInteractivePending { .. } => None,
			RoundFlowState::InteractivePending | RoundFlowState::Redelegating { .. } => None,
			RoundFlowState::InteractiveOngoing { .. } => None,
			RoundFlowState::Failed { .. } => None,
			RoundFlowState::Canceled => None,
			RoundFlowState::Finished { ref funding_tx, .. } => Some(funding_tx),
		}
	}

	/// Whether the interactive part of the round is still ongoing
	///
	/// Includes the wait for the round to start. For an attempt in flight,
	/// use [RoundState::ongoing_attempt].
	pub fn ongoing_participation(&self) -> bool {
		match self.flow {
			RoundFlowState::NonInteractivePending { .. } | RoundFlowState::Redelegating { .. } => false,
			RoundFlowState::InteractivePending => true,
			RoundFlowState::InteractiveOngoing { .. } => true,
			RoundFlowState::Failed { .. } => false,
			RoundFlowState::Canceled => false,
			RoundFlowState::Finished { .. } => false,
		}
	}

	/// Whether an attempt is currently running with the server
	///
	/// Excludes a participation that only waits for its round, which a sync
	/// still has work to do on.
	pub fn ongoing_attempt(&self) -> bool {
		matches!(self.flow, RoundFlowState::InteractiveOngoing { .. })
	}

	/// Tries to cancel the round and returns whether it was succesfully canceled
	/// or if it was already canceled or failed
	pub async fn try_cancel(&mut self, wallet: &Wallet) -> anyhow::Result<bool> {
		let ret = match self.flow {
			RoundFlowState::NonInteractivePending { .. } | RoundFlowState::Redelegating { .. } => {
				//TODO(stevenroose) we have to cancel with server
				bail!("it is currently not yet possible to cancel pending delegated rounds");
			},
			RoundFlowState::Canceled => true,
			RoundFlowState::Failed { .. } => true,
			RoundFlowState::InteractivePending | RoundFlowState::InteractiveOngoing { .. } => {
				self.flow = RoundFlowState::Canceled;
				true
			},
			RoundFlowState::Finished { .. } => false,
		};
		if ret {
			persist_round_failure(wallet, &self.participation, self.movement_id).await
				.context("failed to persist round failure for cancelation")?;
		}
		Ok(ret)
	}

	/// Build this participation without the given inputs, and rebuild the
	/// refresh output from the ones that remain.
	///
	/// Nothing is mutated or persisted, so an already submitted
	/// participation can reach the server before the wallet commits to the
	/// new shape. Use [RoundState::adopt_participation] to take it on.
	///
	/// Returns `None` when the participation cannot be shrunk: too little
	/// value remains to pay the refresh fee and a non-dust output, or it pays
	/// an output this wallet does not own. Cancel or fail it instead.
	async fn try_shrink_participation(
		&self,
		wallet: &Wallet,
		remove: &[VtxoId],
	) -> anyhow::Result<Option<RoundParticipation>> {
		let remaining = self.participation.inputs.iter()
			.filter(|v| !remove.contains(&v.id()))
			.cloned()
			.collect::<Vec<_>>();
		if remaining.len() == self.participation.inputs.len() {
			return Ok(Some(self.participation.clone()));
		}
		if let Some(mid) = self.movement_id {
			let movement = wallet.inner.db.get_movement_by_id(mid).await?;
			anyhow::ensure!(
				!movement.metadata.contains_key("keychat_refresh_safety_version"),
				"identified refresh requires its original authorization owner to requote"
			);
		}

		if !self.is_self_refresh(wallet).await? {
			warn!("Round participation pays an output this wallet doesn't own; \
				refusing to shrink it, as that would redirect the payment",
			);
			return Ok(None);
		}

		// Only an interactive participation is shrunk, and it has no
		// scheduled height.
		let nb_remaining = remaining.len();
		let participation = wallet.build_refresh_participation(remaining).await;

		let built = match participation {
			Ok(p) => p,
			// A remainder that cannot pay the refresh fee and still leave a
			// non-dust output cannot be refreshed on its own.
			Err(e) if matches!(e.downcast_ref::<FeeValidationError>(),
				Some(FeeValidationError::AmountAfterFeeBelowDust { .. })
					| Some(FeeValidationError::FeeExceedsAmount { .. }),
			) => {
				info!("Round participation's {} remaining input(s) cannot cover the \
					refresh fee: {}", nb_remaining, e,
				);
				return Ok(None);
			},
			Err(e) => return Err(e),
		};

		// No inputs left to refresh, so there is nothing to shrink to.
		let Some(mut participation) = built else {
			debug!("Round participation lost every input; it cannot be shrunk");
			return Ok(None);
		};

		debug!("Shrinking round participation from {} to {} inputs",
			self.participation.inputs.len(), nb_remaining,
		);
		participation.unblinded_mailbox_id = self.participation.unblinded_mailbox_id.clone();
		Ok(Some(participation))
	}

	/// Whether every output of this participation pays back into this wallet,
	/// the only shape [RoundState::try_shrink_participation] can rebuild.
	async fn is_self_refresh(&self, wallet: &Wallet) -> anyhow::Result<bool> {
		for output in self.participation.outputs.iter() {
			let user_pubkey = match output.policy {
				VtxoPolicy::Pubkey(PubkeyVtxoPolicy { user_pubkey }) => user_pubkey,
				VtxoPolicy::ServerHtlcSend(_) |
				VtxoPolicy::ServerHtlcSend_v0(_) |
				VtxoPolicy::ServerHtlcRecv(_) |
				VtxoPolicy::ServerHtlcRecv_v0(_) => return Ok(false),
			};
			if wallet.inner.db.get_public_key_idx(&user_pubkey).await?.is_none() {
				return Ok(false);
			}
		}
		Ok(true)
	}

	/// Take on a participation built by
	/// [RoundState::try_shrink_participation], and keep the movement's
	/// consumed VTXOs and amounts in sync with it.
	///
	/// The caller must persist the updated state.
	async fn adopt_participation(
		&mut self,
		wallet: &Wallet,
		participation: RoundParticipation,
	) -> anyhow::Result<()> {
		if let Some(id) = self.movement_id {
			wallet.sync_movement_to_participation(id, &participation).await?;
		}
		self.participation = participation;
		Ok(())
	}

	/// Lock the inputs this participation can still claim for a starting round
	/// attempt, shrinking it to them when others took some.
	///
	/// Returns false when nothing usable remains.
	async fn lock_inputs_and_shrink(&mut self, wallet: &Wallet) -> anyhow::Result<bool> {
		let holder = self.lock_holder();
		if let Some(mid) = self.movement_id {
			let movement = wallet.inner.db.get_movement_by_id(mid).await?;
			if movement.metadata.contains_key("keychat_refresh_safety_version") {
				let ids = self.participation.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
				wallet.lock_vtxos(&ids, holder).await?;
				return Ok(true);
			}
		}
		let unavailable = wallet.lock_available_vtxos(
			&self.participation.inputs, holder.clone(),
		).await?;
		if unavailable.is_empty() {
			return Ok(true);
		}

		// The shrunk participation only holds inputs we just locked.
		let res = match self.try_shrink_participation(wallet, &unavailable).await {
			Ok(Some(shrunk)) => self.adopt_participation(wallet, shrunk).await.map(|_| true),
			Ok(None) => Ok(false),
			Err(e) => Err(e),
		};

		// We locked above, so release on every way out but success without waiting for next sync.
		if !matches!(res, Ok(true)) {
			if let Err(e) = wallet.unlock_vtxos(&self.participation.inputs, holder).await {
				warn!("Failed to release round inputs after a failed shrink: {:#}", e);
			}
		}
		res
	}

	async fn try_start_attempt(
		&mut self,
		wallet: &Wallet,
		attempt: &RoundAttempt,
	) {
		// Drop the previous attempt's stashed nonces: the new attempt
		// regenerates cosign keys, so the old key becomes unreachable.
		if let RoundFlowState::InteractiveOngoing {
			state: AttemptState::AwaitingUnsignedVtxoTree { ref cosign_keys, .. },
			..
		} = self.flow {
			if let Some(k) = cosign_keys.first() {
				wallet.inner.round_secret_nonces.forget(&k.public_key());
			}
		}

		// Inputs are only locked from attempt start. A re-attempt re-locks
		// what this movement already holds.
		match self.lock_inputs_and_shrink(wallet).await {
			Ok(true) => {},
			Ok(false) => {
				warn!("No usable inputs left for round attempt {}:{}",
					attempt.round_seq, attempt.attempt_seq,
				);
				self.flow = RoundFlowState::Canceled;
				return;
			},
			Err(e) => {
				warn!("Failed to lock inputs for round attempt {}:{}: {:#}",
					attempt.round_seq, attempt.attempt_seq, e,
				);
				self.flow = RoundFlowState::Failed {
					error: format!("failed to lock input VTXOs: {:#}", e),
				};
				return;
			},
		}

		match start_attempt(wallet, &self.participation, attempt).await {
			Ok(state) => {
				self.flow = RoundFlowState::InteractiveOngoing {
					round_seq: attempt.round_seq,
					attempt_seq: attempt.attempt_seq,
					state: state,
				};
			},
			Err(e) => {
				self.flow = RoundFlowState::Failed {
					error: format!("{:#}", e),
				};
			},
		}
	}

	/// Processes the given event and returns true if some update was made to the state
	pub async fn process_event(
		&mut self,
		wallet: &Wallet,
		event: &RoundEvent,
	) -> bool {
		let _: Infallible = match self.flow {
			RoundFlowState::InteractivePending => {
				if let RoundEvent::Attempt(e) = event && e.attempt_seq == 0 {
					trace!("Joining round attempt {}:{}", e.round_seq, e.attempt_seq);
					self.try_start_attempt(wallet, e).await;
					return true;
				} else {
					trace!("Ignoring {} event (seq {}:{}), waiting for round to start",
						event.kind(), event.round_seq(), event.attempt_seq(),
					);
					return false;
				}
			},
			RoundFlowState::InteractiveOngoing { round_seq, attempt_seq, ref mut state } => {
				// here we catch the cases where we're in a wrong flow

				if let RoundEvent::Failed(e) = event && e.round_seq == round_seq {
					warn!("Round {} failed by server", round_seq);
					self.flow = RoundFlowState::Failed {
						error: format!("round {} failed by server", round_seq),
					};
					return true;
				}

				if event.round_seq() > round_seq {
					// new round started, we don't support multiple parallel rounds,
					// this means we failed
					self.flow = RoundFlowState::Failed {
						error: format!("round {} started while we were on {}",
							event.round_seq(), round_seq,
						),
					};
					return true;
				}

				if event.attempt_seq() < attempt_seq {
					trace!("ignoring replayed message from old attempt");
					return false;
				}

				if let RoundEvent::Attempt(e) = event && e.attempt_seq > attempt_seq {
					trace!("Joining new round attempt {}:{}", e.round_seq, e.attempt_seq);
					self.try_start_attempt(wallet, e).await;
					return true;
				}
				trace!("Processing event {} for round attempt {}:{} in state {}",
					event.kind(), round_seq, attempt_seq, state.kind(),
				);

				return match progress_attempt(state, wallet, &self.participation, event).await {
					AttemptProgressResult::NotUpdated => false,
					AttemptProgressResult::Updated { new_state } => {
						*state = new_state;
						true
					},
					AttemptProgressResult::Failed(e) => {
						warn!("Round failed with error: {:#}", e);
						self.flow = RoundFlowState::Failed {
							error: format!("{:#}", e),
						};
						true
					},
					AttemptProgressResult::Finished { funding_tx, vtxos, unlock_hash } => {
						self.new_vtxos = vtxos;
						let funding_txid = funding_tx.compute_txid();
						self.flow = RoundFlowState::Finished { funding_tx, unlock_hash };
						if let Some(mid) = self.movement_id {
							if let Err(e) = update_funding_txid(wallet, mid, funding_txid).await {
								warn!("Error updating the round funding txid: {:#}", e);
							}
						}
						true
					},
				};
			},
			RoundFlowState::NonInteractivePending { .. }
				| RoundFlowState::Redelegating { .. }
				| RoundFlowState::Finished { .. }
				| RoundFlowState::Failed { .. }
				| RoundFlowState::Canceled => return false,
		};
	}

	/// Make the next step of progress on the round
	///
	/// Use [StoredRoundState::sync], which stores the state after every
	/// [SyncStep::Checkpoint].
	async fn sync_step(&mut self, wallet: &Wallet, round_id: RoundStateId) -> anyhow::Result<SyncStep> {
		match self.flow {
			RoundFlowState::Finished { ref funding_tx, .. } if self.done => {
				Ok(SyncStep::Done(RoundStatus::Confirmed {
					funding_txid: funding_tx.compute_txid(),
				}))
			},

			RoundFlowState::InteractiveOngoing { .. } => Ok(SyncStep::Done(RoundStatus::Pending)),
			RoundFlowState::InteractivePending => {
				// A pending participation does not lock its inputs, so another
				// operation can have taken one while it waited. Read-only: it
				// only claims what is left once its attempt starts.
				let holder = self.lock_holder();
				let lost = wallet.unavailable_vtxos(&self.participation.inputs, holder).await?;
				if !lost.is_empty() {
					match self.try_shrink_participation(wallet, &lost).await? {
						Some(shrunk) => self.adopt_participation(wallet, shrunk).await?,
						None => {
							info!("Pending round participation cannot be shrunk; canceling it");
							self.flow = RoundFlowState::Canceled;
							persist_round_failure(
								wallet, &self.participation, self.movement_id,
							).await.context("failed to persist round cancelation")?;
							return Ok(SyncStep::Done(RoundStatus::Canceled));
						},
					}
				}

				Ok(SyncStep::Done(RoundStatus::Pending))
			},
			RoundFlowState::Failed { ref error } => {
				persist_round_failure(wallet, &self.participation, self.movement_id).await
					.context("failed to persist round failure")?;
				Ok(SyncStep::Done(RoundStatus::Failed { error: error.clone() }))
			},
			RoundFlowState::Canceled | RoundFlowState::Redelegating { .. } => {
				// A legacy re-delegating state must never submit again. An
				// identified movement stays reserved for its authorization owner.
				if matches!(self.flow, RoundFlowState::Redelegating { .. })
					&& let Some(mid) = self.movement_id
				{
					let movement = wallet.inner.db.get_movement_by_id(mid).await?;
					ensure!(!movement.metadata.contains_key("keychat_refresh_safety_version"),
						"identified refresh requires its original authorization owner to requote");
				}
				// If its replacement holds the movement, leave the inputs to it.
				if let Some(movement_id) = self.movement_id {
					let replaced = wallet.pending_round_states().await?.iter().any(|s| {
						s.state().movement_id == Some(movement_id) && matches!(s.state().flow,
							RoundFlowState::NonInteractivePending { .. } | RoundFlowState::Finished { .. }
						)
					});
					if replaced {
						self.movement_id = None;
						return Ok(SyncStep::Done(RoundStatus::Canceled));
					}
				}
				persist_round_failure(wallet, &self.participation, self.movement_id).await
					.context("failed to persist round failure")?;
				Ok(SyncStep::Done(RoundStatus::Canceled))
			},

			RoundFlowState::NonInteractivePending { unlock_hash, scheduled_height } => {
				self.sync_delegated(wallet, round_id, unlock_hash, scheduled_height).await
			},
			RoundFlowState::Finished { ref funding_tx, unlock_hash } => {
				let funding_txid = funding_tx.compute_txid();
				let confirmed = check_funding_tx_confirmations(
					wallet, funding_txid, &funding_tx,
				).await.context("error checking funding tx confirmations")?;
				if !confirmed {
					trace!("Funding tx {} not yet deeply enough confirmed", funding_txid);
					return Ok(SyncStep::Done(RoundStatus::Unconfirmed { funding_txid }));
				}

				// Once the forfeits are out, the server can claim our inputs,
				// and only the cosigned new VTXOs let us claim their value back
				// with the preimage it reveals. So the forfeits only go out
				// once the cosigned VTXOs are stored.
				ensure!(!self.new_vtxos.is_empty(), "finished round has no output VTXOs");
				if !self.sent_forfeit_sigs
					|| self.new_vtxos.iter().any(|vtxo| !vtxo.has_unlock_signature())
				{
					// Pre-0.9.1 records can have only the sent flag, with
					// no durable leaf cosignatures to use on restart.
					hark_cosign_leaves(
						wallet, &self.participation, &mut self.new_vtxos, funding_tx,
					).await.context("error preparing to forfeit VTXOs after round")?;
				}
				let forfeits = hark_forfeit_bundles(wallet, &self.participation, unlock_hash)
					.await.context("error signing forfeits after round")?;
				if !self.sent_forfeit_sigs {
					check_safe_to_forfeit(wallet, &self.participation, &self.new_vtxos).await?;
				}
				self.sent_forfeit_sigs = true;
				// Repeat the durable write on retry as well: cancellation
				// can leave the in-memory flag set during the previous write.
				Ok(SyncStep::CheckpointAndForfeit(forfeits))
			},
		}
	}

	/// Reconcile the original participation without creating a replacement.
	async fn sync_delegated(
		&mut self,
		wallet: &Wallet,
		round_id: RoundStateId,
		unlock_hash: UnlockHash,
		scheduled_height: Option<BlockHeight>,
	) -> anyhow::Result<SyncStep> {
		let waiting = self.is_scheduled_waiting();
		let mut native_margin_tip = None;
		if waiting {
			let mid = self.movement_id.context("scheduled movement missing")?;
			let movement = wallet.inner.db.get_movement_by_id(mid).await?;
			if movement.metadata.get("keychat_refresh_exit_intent").and_then(|v| v.as_bool()) == Some(true) {
				self.flow = RoundFlowState::Canceled;
				return Ok(SyncStep::Done(RoundStatus::Canceled));
			}
			let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
			let next = movement.metadata.get("keychat_scheduled_next_check")
				.and_then(|v| v.as_u64()).unwrap_or(0);
			if now < next && wallet.gone_vtxos(&self.participation.inputs).await?.is_empty()
				&& wallet.chain().tip().await? < scheduled_height.context("scheduled height missing")?
			{
				return Ok(SyncStep::Done(RoundStatus::Pending));
			}
		} else if !self.sent_forfeit_sigs && self.movement_id.is_none() {
			// For an upstream submission with no local movement, retain the
			// upstream margin logic. Keychat confirmations use the stored
			// movement and authenticate the original input set before dropping it.
			let tip = wallet.chain().tip().await?;
			let before_height = scheduled_height.is_some_and(|h| h > tip);
			let lost = wallet.gone_vtxos(&self.participation.inputs).await?;
			if !lost.is_empty() && (lost.len() < self.participation.inputs.len() || before_height) {
				self.flow = RoundFlowState::Canceled;
				persist_round_cancelation(wallet, &self.participation, self.movement_id).await?;
				return Ok(SyncStep::Done(RoundStatus::Canceled));
			}
			if before_height {
				let margin = wallet.config().vtxo_refresh_schedule_margin;
				if scheduled_height.is_some_and(|h| tip + margin < h)
					|| wallet.refresh_manager().margin_checked(unlock_hash)
				{
					return Ok(SyncStep::Done(RoundStatus::Pending));
				}
				native_margin_tip = Some(tip);
			}
		}

		let mut progress = self.progress_delegated(wallet, round_id, unlock_hash, scheduled_height).await
			.context("error progressing delegated round")?;
		if matches!(progress, HarkProgressResult::RoundPending) && self.is_scheduled_waiting() {
			let mut inputs = Vec::with_capacity(self.participation.inputs.len());
			for input in &self.participation.inputs {
				inputs.push(wallet.get_vtxo_by_id(input.id()).await?);
			}
			wallet.reconcile_refresh_candidate_server_states(&inputs).await?;
			if !wallet.gone_vtxos(&self.participation.inputs).await?.is_empty() {
				// Own-round consumption can look like a payment. Query the
				// original participation again before treating it as invalidated.
				progress = self.progress_delegated(wallet, round_id, unlock_hash, scheduled_height).await?;
				if matches!(progress, HarkProgressResult::RoundPending) {
					let movement = self.movement_id.context("scheduled movement missing")?;
					wallet.inner.movements.patch_metadata(movement, &serde_json::json!({
						"keychat_scheduled_refresh_invalidated": true,
					})).await?;
					persist_round_failure(wallet, &self.participation, self.movement_id).await?;
					self.flow = RoundFlowState::Canceled;
					info!("ArkRefresh event=schedule_invalidated movement={} reason=input_consumed target_height={:?} inputs={}",
						movement, scheduled_height, self.participation.inputs.len());
					return Ok(SyncStep::Done(RoundStatus::Canceled));
				}
			}
		}

		match progress {
			HarkProgressResult::RoundPending => {
				if self.is_scheduled_waiting() {
					let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
					let next = now.saturating_add(6 * 60 * 60);
					let movement = self.movement_id.context("scheduled movement missing")?;
					let mut metadata = serde_json::json!({"keychat_scheduled_next_check": next});
					if wallet.chain().last_observed_tip().await.zip(scheduled_height)
						.is_some_and(|(tip, target)| tip >= target)
					{
						let original = wallet.inner.db.get_movement_by_id(movement).await?;
						let since = original.metadata.get("keychat_scheduled_due_pending_since")
							.and_then(|v| v.as_u64()).unwrap_or(now);
						metadata["keychat_scheduled_due_pending_since"] = serde_json::json!(since);
						metadata["keychat_scheduled_due_pending_checked"] = serde_json::json!(now);
					}
					wallet.inner.movements.patch_metadata(movement, &metadata).await?;
					info!("ArkRefresh event=schedule_waiting movement={} target_height={:?} inputs={} next_check_at={}",
						movement, scheduled_height, self.participation.inputs.len(), next);
				} else if let Some((height, tip)) = scheduled_height.zip(native_margin_tip) {
					wallet.refresh_manager().record_margin_check(unlock_hash, height, tip);
				}
				Ok(SyncStep::Done(RoundStatus::Pending))
			},
			HarkProgressResult::MovementCreated => Ok(SyncStep::Checkpoint),
			HarkProgressResult::RoundNotFound if self.sent_forfeit_sigs => {
				error!("Server reports round participation not found after we may have sent forfeits");
				Ok(SyncStep::Done(RoundStatus::Pending))
			},
			HarkProgressResult::RoundNotFound => {
				if let Some(mid) = self.movement_id {
					let original = wallet.inner.db.get_movement_by_id(mid).await?;
					if original.metadata.get("keychat_scheduled_refresh").and_then(|v| v.as_bool()) == Some(true) {
						wallet.inner.movements.patch_metadata(mid, &serde_json::json!({
							"keychat_scheduled_refresh_invalidated": true,
						})).await?;
						info!("ArkRefresh event=schedule_invalidated movement={} reason=server_not_found target_height={:?}",
							mid, scheduled_height);
					}
				}
				persist_round_failure(wallet, &self.participation, self.movement_id).await?;
				let error = "server reports round participation not found".to_owned();
				self.flow = RoundFlowState::Failed { error: error.clone() };
				Ok(SyncStep::Done(RoundStatus::Failed { error }))
			},
			HarkProgressResult::Issued { funding_tx, new_vtxos } => {
				self.new_vtxos = new_vtxos;
				self.flow = RoundFlowState::Finished { funding_tx, unlock_hash };
				Ok(SyncStep::Checkpoint)
			},
			HarkProgressResult::FundingTxUnconfirmed { funding_txid } => {
				if let Some(mid) = self.movement_id {
					update_funding_txid(wallet, mid, funding_txid).await
						.context("failed to update funding txid in DB")?;
				}
				Ok(SyncStep::Done(RoundStatus::Unconfirmed { funding_txid }))
			},
		}
	}

	async fn progress_delegated(
		&mut self,
		wallet: &Wallet,
		round_id: RoundStateId,
		unlock_hash: UnlockHash,
		scheduled_height: Option<BlockHeight>,
	) -> anyhow::Result<HarkProgressResult> {
		let (mut srv, ark_info) = wallet.require_server().await?;

		let resp = match srv.client.round_participation_status(protos::RoundParticipationStatusRequest {
			unlock_hash: unlock_hash.to_byte_array().to_vec(),
			attestation: RoundParticipationStatusAttestation::new(
				unlock_hash, &wallet.mailbox_keypair(),
			).serialize(),
		}).await {
			Ok(resp) => resp.into_inner(),
			Err(err) if err.code() == tonic::Code::NotFound => {
				return Ok(HarkProgressResult::RoundNotFound);
			},
			Err(err) => {
				return Err(anyhow::Error::from(err).context("error checking round participation status"));
			},
		};
		if self.is_scheduled_waiting() && resp.status != protos::RoundParticipationStatus::RoundPartPending as i32 {
			let mid = self.movement_id.context("scheduled movement missing")?;
			wallet.inner.db.pause_scheduled_round(round_id, mid).await?;
			self.scheduled_waiting = false;
			info!("ArkRefresh event=waiting_revoked movement={} server_status={} target_height={:?} reason=non_pending_status",
				mid, resp.status, scheduled_height);
		}

		let status = protos::RoundParticipationStatus::try_from(resp.status)
			.context("unknown status from server")?;

		if status == protos::RoundParticipationStatus::RoundPartPending {
			trace!("Hark round still pending");
			return Ok(HarkProgressResult::RoundPending);
		}

		let mut input_ids = HashSet::with_capacity(resp.input_vtxo_ids.len());
		for bytes in &resp.input_vtxo_ids {
			let id = VtxoId::from_bytes(bytes).context("invalid input VTXO ID from server")?;
			ensure!(input_ids.insert(id), "server reported duplicate delegated round inputs");
		}
		ensure!(self.participation.inputs.len() == input_ids.len()
			&& self.participation.inputs.iter().all(|v| input_ids.remove(&v.id())),
			"server reported different delegated round inputs");
		if let Some(height) = resp.scheduled_height {
			ensure!(scheduled_height == Some(BlockHeight::new(height)),
				"server reported a different delegated round height");
		}

		// Since we got here, we clearly don't think we're finished.
		// So even if the server thinks we did the dance before, we need the
		// cosignature on the leaf tx so we need to do the dance again.
		// "Guilty feet have got no rhythm."
		if status == protos::RoundParticipationStatus::RoundPartReleased {
			let preimage = resp.unlock_preimage.as_ref().map(|p| p.as_hex());
			warn!("Server says preimage was already released for hArk participation \
				with unlock hash {}. Supposed preimage: {:?}", unlock_hash, preimage,
			);
		}

		let funding_tx_bytes = resp.round_funding_tx
			.context("funding txid should be provided when status is not pending")?;
		let funding_tx = deserialize::<Transaction>(&funding_tx_bytes)
			.context("invalid funding txid")?;
		let funding_txid = funding_tx.compute_txid();
		trace!("Funding tx for round participation with unlock hash {}: {} ({})",
			unlock_hash, funding_tx.compute_txid(), funding_tx_bytes.as_hex(),
		);

		// Check the confirmation status of the funding tx
		let confirmed = check_funding_tx_confirmations(wallet, funding_txid, &funding_tx).await
			.context("checking funding tx confirmations")?;

		// A scheduled refresh gets its movement once the server has run it.
		// The state is stored before the inputs are locked under it, and the
		// movement is keyed by the unlock hash, so a crash finds it again.
		if self.movement_id.is_none() {
			let update = self.participation.to_movement_update()?;
			let id = wallet.inner.movements.get_or_create_movement_with_action(
				Subsystem::ROUND,
				RoundMovement::Refresh.to_string(),
				&delegated_refresh_action_id(unlock_hash),
				update,
			).await.context("failed to create the movement of an issued delegated round")?;
			self.movement_id = Some(id);
			self.scheduled_waiting = false;
			return Ok(HarkProgressResult::MovementCreated);
		}

		let new_vtxos = resp.output_vtxos.into_iter()
			.map(|v| <Vtxo<Full>>::deserialize(&v))
			.collect::<Result<Vec<_>, _>>()
			.context("invalid output VTXOs from server")?;

		// Check that the vtxos match our participation in the exact order, and that
		// the server-chosen tree parameters are safe, before we forfeit our inputs.
		let tip = wallet.inner.chain.tip().await
			.context("chain source error")?;
		check_round_matches_participation(
			&self.participation, unlock_hash, &new_vtxos, &funding_tx, &ark_info, scheduled_height,
			tip, wallet.inner.config.vtxo_exit_margin,
		)
			.context("new VTXOs received from server don't match our participation")?;

		// Take the original movement's inputs only after verifying that the
		// issued funding transaction and outputs match its participation.
		let mid = self.movement_id.context("delegated round lost its movement")?;
		let movement = wallet.inner.db.get_movement_by_id(mid).await?;
		if movement.metadata.get("keychat_scheduled_refresh_waiting").and_then(|v| v.as_bool()) == Some(true) {
			wallet.inner.db.activate_scheduled_round(round_id, mid).await?;
			info!("ArkRefresh event=round_activated movement={} target_height={:?} inputs={} reason=funding_verified",
				mid, scheduled_height, self.participation.inputs.len());
		} else if !movement.metadata.contains_key("keychat_refresh_safety_version") {
			// A seed recovery can import already-forfeited inputs as Spent.
			// Upstream's forced lock lets that recovered round claim its outputs.
			let input_ids = self.participation.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
			wallet.inner.db.steal_lock(&input_ids, self.lock_holder()).await
				.context("failed to lock inputs of issued delegated round")?;
		}
		if !confirmed {
			return Ok(HarkProgressResult::FundingTxUnconfirmed { funding_txid });
		}

		Ok(HarkProgressResult::Issued { funding_tx, new_vtxos })
	}

	/// Send our forfeits and store the outcome of the round
	///
	/// Only call this once the cosigned [RoundState::new_vtxos] are stored.
	async fn finish_swap(
		&mut self,
		wallet: &Wallet,
		forfeits: &[HashLockedForfeitBundle],
	) -> anyhow::Result<RoundStatus> {
		let RoundFlowState::Finished { ref funding_tx, unlock_hash } = self.flow else {
			bail!("can only forfeit for a finished round");
		};

		hark_send_forfeits(wallet, forfeits, &mut self.new_vtxos, funding_tx, unlock_hash,
			self.movement_id,
		).await
			.context("error after having signed and sent forfeit signatures to server")?;

		persist_round_success(
			wallet,
			&self.participation,
			self.movement_id,
			&self.new_vtxos,
			funding_tx,
		).await.context("failed to store successful round in DB!")?;

		self.done = true;
		if let Some(mid) = self.movement_id {
			info!("ArkRefresh event=round_settled movement={} inputs={}",
				mid, self.participation.inputs.len(),
			);
		}

		Ok(RoundStatus::Confirmed { funding_txid: funding_tx.compute_txid() })
	}

	/// Once we know the signed round funding tx, this returns the output VTXOs
	/// for this round.
	pub fn output_vtxos(&self) -> Option<&[Vtxo<Full>]> {
		if self.new_vtxos.is_empty() {
			None
		} else {
			Some(&self.new_vtxos)
		}
	}

	/// The holder under which this round locks its inputs.
	#[allow(deprecated)]
	pub fn lock_holder(&self) -> Option<VtxoLockHolder> {
		self.movement_id.map(|id| VtxoLockHolder::Movement { id })
	}

	/// Returns the input VTXOs that are locked in this round, but only
	/// if no output VTXOs were issued yet.
	pub fn locked_pending_inputs(&self) -> &[Vtxo<Full>] {
		if self.has_unlocked_delegated_inputs() { return &[]; }
		//TODO(stevenroose) consider if we can't just drop the state after forfeit exchange
		match self.flow {
			// These are candidates, not a claim that the inputs are locked: a
			// participation awaiting its round holds no lock until an attempt
			// starts, or until the server issues a delegated round.
			// pending_round_input_vtxos keeps only the ones locked by this
			// round's movement.
			RoundFlowState::NonInteractivePending { .. }
				| RoundFlowState::Redelegating { .. }
				| RoundFlowState::InteractivePending
				| RoundFlowState::InteractiveOngoing { .. }
			=> {
				&self.participation.inputs
			},
			RoundFlowState::Finished { .. } => if self.done {
				// inputs already unlocked
				&[]
			} else {
				&self.participation.inputs
			},
			RoundFlowState::Failed { .. }
				| RoundFlowState::Canceled
			=> {
				// inputs already unlocked
				&[]
			},
		}
	}

	/// The balance pending in this round
	///
	/// This becomes zero once the new round VTXOs are unlocked.
	pub fn pending_balance(&self) -> Amount {
		if self.done || self.has_unlocked_delegated_inputs() {
			return Amount::ZERO;
		}

		match self.flow {
			RoundFlowState::NonInteractivePending { .. }
				| RoundFlowState::Redelegating { .. }
				| RoundFlowState::InteractivePending
				| RoundFlowState::InteractiveOngoing { .. }
				| RoundFlowState::Finished { .. }
			=> {
				self.participation.outputs.iter().map(|o| o.amount).sum()
			},
			RoundFlowState::Failed { .. } | RoundFlowState::Canceled => {
				Amount::ZERO
			},
		}
	}

}

/// The outcome of one step of syncing a [RoundState]
enum SyncStep {
	/// The state must be stored before the next step
	Checkpoint,
	/// The state must be stored, then these forfeits sent with
	/// [RoundState::finish_swap]
	CheckpointAndForfeit(Vec<HashLockedForfeitBundle>),
	/// Nothing more to do for now
	Done(RoundStatus),
}

impl StoredRoundState {
	/// Sync the round's status and return it
	///
	/// The state is stored whenever a step must be durable before the next
	/// one, such as right before our forfeits go out.
	///
	/// When success or failure is returned, the round state can be eliminated
	pub async fn sync(&mut self, wallet: &Wallet) -> anyhow::Result<RoundStatus> {
		let _owner = wallet.inner.hark_lifecycle.begin()?;
		let _guard = wallet.refresh_recovery_lock().await?;
		let id = self.id();
		loop {
			match self.state_mut().sync_step(wallet, id).await? {
				SyncStep::Checkpoint => {
					wallet.inner.db.update_round_state(self).await
						.context("failed to store round state")?;
				},
				SyncStep::CheckpointAndForfeit(forfeits) => {
					store_hark_forfeit_checkpoint(
						wallet.inner.db.as_ref(), self, &wallet.inner.hark_lifecycle,
					).await?;
					return self.state_mut().finish_swap(wallet, &forfeits).await;
				},
				SyncStep::Done(status) => return Ok(status),
			}
		}
	}
}

/// The state of the process flow of a round
///
/// This tracks the progress of the interactive part of the round, from
/// waiting to start until finishing either succesfully or with a failure.
#[derive(Clone)]
pub enum RoundFlowState {
	/// Read older checkpoints without repeating an unresolved delegation.
	Redelegating { scheduled_height: Option<BlockHeight> },
	/// We don't do flow and we just wait for the round to finish
	NonInteractivePending {
		unlock_hash: UnlockHash,
		/// The block height we asked the server to schedule this participation
		/// for, if any. We use it to verify the server honoured our schedule:
		/// the new VTXOs must not expire before this height.
		scheduled_height: Option<BlockHeight>,
	},

	/// Waiting for round to happen
	InteractivePending,
	/// Interactive part ongoing
	InteractiveOngoing {
		round_seq: RoundSeq,
		attempt_seq: usize,
		state: AttemptState,
	},

	/// The round is issued: the interactive part finished, or the server
	/// issued our delegated participation. Waiting for confirmation and for
	/// the swap of our inputs for the new VTXOs.
	Finished {
		funding_tx: Transaction,
		unlock_hash: UnlockHash,
	},

	/// Failed during round
	Failed {
		error: String,
	},

	/// User canceled round
	Canceled,
}

/// The state of a single round attempt
///
/// For each attempt that we participate in, we keep the state of our concrete
/// participation.
#[derive(Clone)]
pub enum AttemptState {
	AwaitingAttempt,
	AwaitingUnsignedVtxoTree {
		cosign_keys: Vec<Keypair>,
		unlock_hash: UnlockHash,
	},
	AwaitingFinishedRound {
		unsigned_round_tx: Transaction,
		vtxos_spec: VtxoTreeSpec,
		unlock_hash: UnlockHash,
	},
}

impl AttemptState {
	/// The state kind represented as a string
	fn kind(&self) -> &'static str {
		match self {
			Self::AwaitingAttempt => "AwaitingAttempt",
			Self::AwaitingUnsignedVtxoTree { .. } => "AwaitingUnsignedVtxoTree",
			Self::AwaitingFinishedRound { .. } => "AwaitingFinishedRound",
		}
	}
}

/// Result from trying to progress an ongoing round attempt
enum AttemptProgressResult {
	Finished {
		funding_tx: Transaction,
		vtxos: Vec<Vtxo<Full>>,
		unlock_hash: UnlockHash,
	},
	Failed(anyhow::Error),
	/// When the state changes, this variant is returned
	///
	/// If during the processing, we have signed any forfeit txs and tried
	/// sending them to the server, the [UnconfirmedRound] instance is returned
	/// so that it can be stored in the state.
	Updated {
		new_state: AttemptState,
	},
	NotUpdated,
}

/// Reject shapes the authenticated server's advertised limits cannot accept.
fn check_participation_limits(participation: &RoundParticipation, info: &ArkInfo) -> anyhow::Result<()> {
	let (max_inputs, _) = Wallet::refresh_participation_limits(info);
	ensure!(!participation.inputs.is_empty() && participation.inputs.len() <= max_inputs,
		"a round participation must have between 1 and {} input VTXOs, got {}",
		max_inputs, participation.inputs.len());
	let mut ids = HashSet::with_capacity(participation.inputs.len());
	ensure!(participation.inputs.iter().all(|v| ids.insert(v.id())),
		"round participation has duplicate input VTXOs");
	ensure!(participation.outputs.len() <= info.max_round_participation_outputs,
		"a round participation can have at most {} output VTXOs, got {}",
		info.max_round_participation_outputs, participation.outputs.len());
	if let Some(max) = info.max_round_amount {
		let requested = participation.total_out().context("round output amount overflow")?;
		ensure!(max != Amount::ZERO && requested <= max,
			"round output amount exceeds the server's maximum round amount of {}", max);
	}
	if let Some(max) = info.max_vtxo_amount {
		ensure!(participation.outputs.iter().all(|output| output.amount <= max),
			"round output exceeds the server's maximum VTXO amount of {}", max);
	}
	Ok(())
}

/// Participate in the new round attempt by submitting our round participation
async fn start_attempt(
	wallet: &Wallet,
	participation: &RoundParticipation,
	event: &RoundAttempt,
) -> anyhow::Result<AttemptState> {
	let (mut srv, ark_info) = wallet.require_server().await.context("server not available")?;
	check_participation_limits(participation, &ark_info)?;

	// Assign cosign pubkeys to the payment requests.
	let cosign_keys = iter::repeat_with(|| Keypair::new(&SECP, &mut rand::thread_rng()))
		.take(participation.outputs.len())
		.collect::<Vec<_>>();

	// Prepare round participation info.
	// For each of our requested vtxo output, we need a set of public and secret nonces.
	let cosign_nonces = cosign_keys.iter()
		.map(|key| {
			let mut secs = Vec::with_capacity(ark_info.nb_round_nonces);
			let mut pubs = Vec::with_capacity(ark_info.nb_round_nonces);
			for _ in 0..ark_info.nb_round_nonces {
				let (s, p) = musig::nonce_pair(key);
				secs.push(s);
				pubs.push(p);
			}
			(secs, pubs)
		})
		.take(participation.outputs.len())
		.collect::<Vec<(Vec<SecretNonce>, Vec<PublicNonce>)>>();


	// The round has now started. We can submit our payment.
	debug!("Submitting payment request with {} inputs and {} vtxo outputs",
		participation.inputs.len(), participation.outputs.len(),
	);

	// Build signed requests with mailbox IDs
	let unblinded_mailbox_id = wallet.mailbox_identifier();
	let signed_reqs = participation.outputs.iter()
		.zip(cosign_keys.iter())
		.zip(cosign_nonces.iter())
		.map(|((req, cosign_key), (_sec, pub_nonces))| {
			SignedVtxoRequest {
				vtxo: req.clone(),
				cosign_pubkey: cosign_key.public_key(),
				nonces: pub_nonces.clone(),
			}
		})
		.collect::<Vec<_>>();

	let mut input_vtxos = Vec::with_capacity(participation.inputs.len());
	for vtxo in participation.inputs.iter() {
		let keypair = wallet.get_vtxo_key(vtxo).await?;
		input_vtxos.push(protos::InputVtxo {
			vtxo_id: vtxo.id().to_bytes().to_vec(),
			attestation: {
				let attestation = RoundAttemptAttestation::new(
					event.challenge, vtxo.id(), &signed_reqs, &keypair,
				);
				attestation.serialize()
			},
		});
	}

	// Register VTXO transaction chains with server before round participation
	wallet.register_vtxo_transactions_with_server(&participation.inputs).await?;

	let resp = srv.client.submit_payment(protos::SubmitPaymentRequest {
		input_vtxos: input_vtxos,
		vtxo_requests: signed_reqs.into_iter().map(Into::into).collect(),
		#[allow(deprecated)]
		offboard_requests: vec![],
		unblinded_mailbox_id: Some(unblinded_mailbox_id.serialize()),
	}).await.context("Ark server refused our payment submission")?;
	let unlock_hash = UnlockHash::from_bytes(&resp.into_inner().unlock_hash)?;

	// Stash nonces in memory only. Empty `cosign_keys` means no VTXO
	// outputs (offboard-only) — nothing to stash.
	if let Some(k) = cosign_keys.first() {
		wallet.inner.round_secret_nonces.stash(
			k.public_key(),
			cosign_nonces.into_iter().map(|(sec, _pub)| sec).collect(),
		);
	}

	Ok(AttemptState::AwaitingUnsignedVtxoTree { unlock_hash, cosign_keys })
}

async fn hark_cosign_leaf(
	wallet: &Wallet,
	srv: &mut ServerConnection,
	funding_tx: &Transaction,
	vtxo: &mut Vtxo<Full>,
) -> anyhow::Result<()> {
	let user_pubkey = vtxo.user_pubkey()
		.with_context(|| format!("VTXO {} has unsupported policy", vtxo.id()))?;
	let key = wallet.pubkey_keypair(&user_pubkey).await
		.context("error fetching keypair")?
		.with_context(|| format!(
			"keypair {} not found for VTXO {}", user_pubkey, vtxo.id(),
		))?.1;
	let (ctx, cosign_req) = LeafVtxoCosignContext::new(vtxo, funding_tx, &key)
		.with_context(|| format!("can't cosign leaf of VTXO {}", vtxo.id()))?;
	let cosign_resp = srv.client.request_leaf_vtxo_cosign(
		protos::LeafVtxoCosignRequest::from(cosign_req),
	).await
		.with_context(|| format!("error requesting leaf cosign for vtxo {}", vtxo.id()))?
		.into_inner().try_into()
		.context("bad leaf vtxo cosign response")?;
	ensure!(ctx.finalize(vtxo, cosign_resp),
		"failed to finalize VTXO leaf signature for VTXO {}", vtxo.id(),
	);

	Ok(())
}

#[derive(Debug, thiserror::Error)]
enum HarkForfeitError {
	/// An error happened after we sent forfeit signatures to the server
	#[error("error after forfeits were sent")]
	SentForfeits(#[source] anyhow::Error),
	/// An error happened before we sent forfeit signatures to the server
	#[error("error before forfeits were sent")]
	Err(#[source] anyhow::Error),
}

async fn wait_hark_forfeit_response<T, E: Into<anyhow::Error>>(
	stop: &tokio_util::sync::CancellationToken,
	response: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, HarkForfeitError> {
	use std::sync::atomic::{AtomicBool, Ordering};
	let polled = AtomicBool::new(false);
	tokio::pin!(response);
	tokio::select! {
		biased;
		_ = stop.cancelled() => {
			let error = anyhow!("Hark forfeit response wait interrupted");
			if polled.load(Ordering::Acquire) { Err(HarkForfeitError::SentForfeits(error)) }
			else { Err(HarkForfeitError::Err(error)) }
		},
		result = std::future::poll_fn(|cx| {
			polled.store(true, Ordering::Release);
			response.as_mut().poll(cx)
		}) => result.map_err(|error| HarkForfeitError::SentForfeits(error.into().context("forfeit vtxos call failed"))),
	}
}

async fn checkpointed_hark_forfeit_response<T, E: Into<anyhow::Error>>(
	wallet: &Wallet,
	movement_id: Option<MovementId>,
	response: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, HarkForfeitError> {
	// Persist before polling the RPC, including its cancellation window. This
	// flag is monotonic and independent of a round row that may later disappear.
	if let Some(mid) = movement_id {
		wallet.inner.movements.patch_metadata(mid, &serde_json::json!({
			"keychat_refresh_forfeit_started": true,
		})).await.context("persist forfeit send boundary").map_err(HarkForfeitError::Err)?;
	}
	let stop = wallet.inner.hark_lifecycle.token();
	wait_hark_forfeit_response(&stop, response).await
}
/// Preserve cosigned leaves and the possibly-sent flag together before forfeiting.
async fn store_hark_forfeit_checkpoint(
	db: &dyn crate::persist::BarkPersister,
	state: &StoredRoundState,
	lifecycle: &crate::hark_lifecycle::HarkLifecycle,
) -> anyhow::Result<()> {
	if let Err(error) = db.update_round_state(state).await {
		lifecycle.persistence_failed();
		return Err(error.context("failed to store round state before forfeiting"));
	}
	Ok(())
}

/// Get the leaves of our new VTXOs cosigned by the server
///
/// This is the first step of the hArk VTXO swap protocol. Nothing here commits
/// us to the swap, so on error it is safe to call this again at a later time.
async fn hark_cosign_leaves(
	wallet: &Wallet,
	participation: &RoundParticipation,
	output_vtxos: &mut [Vtxo<Full>],
	funding_tx: &Transaction,
) -> anyhow::Result<()> {
	let (mut srv, _) = wallet.require_server().await?;

	// before we start make sure the server has our input vtxo signatures
	wallet.register_vtxo_transactions_with_server(&participation.inputs).await
		.context("couldn't send our input vtxo transactions to server")?;

	for vtxo in output_vtxos.iter_mut() {
		hark_cosign_leaf(wallet, &mut srv, funding_tx, vtxo).await?;
	}

	Ok(())
}

/// Check that the new VTXOs still leave us enough room for a unilateral exit
/// before we hand the server the forfeits of our inputs
async fn check_safe_to_forfeit(
	wallet: &Wallet,
	participation: &RoundParticipation,
	output_vtxos: &[Vtxo<Full>],
) -> anyhow::Result<()> {
	// If we are refreshing only expired inputs, we don't care.
	// Our new VTXOs could have been prepared a long time ago as well.
	let tip = wallet.inner.chain.tip().await.context("chain source error")?;
	if participation.inputs.iter().any(|v| v.expiry_height() > tip) {
		let max_input_exit_delta = participation.inputs.iter().map(|v| v.exit_delta()).max()
			.expect("minimum one input");
		check_output_vtxos_exitable(
			output_vtxos, tip, wallet.inner.config.vtxo_exit_margin, max_input_exit_delta,
		).context("refusing to forfeit our input VTXOs")?;
	}
	Ok(())
}

/// Sign the forfeits of our inputs with fresh nonces from the server
async fn hark_forfeit_bundles(
	wallet: &Wallet,
	participation: &RoundParticipation,
	unlock_hash: UnlockHash,
) -> anyhow::Result<Vec<HashLockedForfeitBundle>> {
	let (mut srv, _) = wallet.require_server().await?;

	let mut user_keys = Vec::with_capacity(participation.inputs.len());
	for input in &participation.inputs {
		let user_pubkey = input.user_pubkey()
			.with_context(|| format!("input VTXO {} has unsupported policy", input.id()))?;
		let user_key = wallet.pubkey_keypair(&user_pubkey).await
			.ok().flatten().with_context(|| format!(
				"failed to fetch keypair for vtxo user pubkey {}", user_pubkey,
			))?.1;
		user_keys.push(user_key);
	}

	// the server caps the number of vtxo ids per nonces request, so for
	// large participations we request the nonces in chunks
	let mut server_nonces = Vec::with_capacity(participation.inputs.len());
	let chunks = participation.inputs.chunks(MAX_NB_FORFEIT_NONCE_IDS)
		.zip(user_keys.chunks(MAX_NB_FORFEIT_NONCE_IDS));
	for (inputs, keys) in chunks {
		let nonces = srv.client.request_forfeit_nonces(protos::ForfeitNoncesRequest {
			unlock_hash: unlock_hash.to_byte_array().to_vec(),
			vtxo_ids: inputs.iter().map(|v| v.id().to_bytes().to_vec()).collect(),
			attestations: inputs.iter().zip(keys)
				.map(|(v, key)| ForfeitNoncesAttestation::new(unlock_hash, v.id(), key).serialize())
				.collect(),
		}).await
			.context("request forfeits nonces call failed")?
			.into_inner().public_nonces.into_iter()
			.map(|b| musig::PublicNonce::from_bytes(b))
			.collect::<Result<Vec<_>, _>>()
			.context("invalid forfeit nonces")?;

		if nonces.len() != inputs.len() {
			bail!("server sent {} nonce pairs, expected {}", nonces.len(), inputs.len());
		}
		server_nonces.extend(nonces);
	}

	let mut forfeit_bundles = Vec::with_capacity(participation.inputs.len());
	for ((input, nonces), user_key) in participation.inputs.iter().zip(server_nonces).zip(&user_keys) {
		forfeit_bundles.push(HashLockedForfeitBundle::new(
			input, unlock_hash, user_key, &nonces,
		)?);
	}
	Ok(forfeit_bundles)
}

/// Send the forfeits of our inputs to the server in return for the unlock
/// preimage, and complete our new VTXOs with it
///
/// This is the last step of the hArk VTXO swap protocol. The leaves of the
/// `output_vtxos` must have been cosigned by [hark_cosign_leaves].
///
/// NB the server allows the forfeits to be sent multiple times, so if this
/// function fails, it's safe to sign new forfeits and call it again
async fn hark_send_forfeits(
	wallet: &Wallet,
	forfeit_bundles: &[HashLockedForfeitBundle],
	output_vtxos: &mut [Vtxo<Full>],
	funding_tx: &Transaction,
	unlock_hash: UnlockHash,
	movement_id: Option<MovementId>,
) -> anyhow::Result<()> {
	let (mut srv, _) = wallet.require_server().await?;

	// Capture this generation; replacing it cannot revive an old response wait.
	let preimage = checkpointed_hark_forfeit_response(wallet, movement_id,
		srv.client.forfeit_vtxos(protos::ForfeitVtxosRequest {
			forfeit_bundles: forfeit_bundles.iter().map(|b| b.serialize()).collect(),
		})
	).await?
		.into_inner().unlock_preimage.as_slice().try_into()
		.context("invalid preimage length")?;

	for vtxo in output_vtxos.iter_mut() {
		if !vtxo.provide_unlock_preimage(preimage) {
			bail!("invalid preimage for vtxo {} with supposed unlock hash {}",
				vtxo.id(), unlock_hash,
			);
		}

		// then validate the vtxo works
		vtxo.validate(&funding_tx).with_context(|| format!(
			"new VTXO {} does not pass validation after hArk forfeit protocol", vtxo.id(),
		))?;
	}

	// then register the output vtxos with the server
	wallet.register_vtxo_transactions_with_server(output_vtxos).await
		.context("couldn't register output vtxo transactions with server")?;

	Ok(())
}

/// Check that a new round VTXO is valid up to its terminal hash-locked
/// transition, and that this transition is locked by `unlock_hash`
///
/// The forfeits of our inputs only release the preimage of `unlock_hash`,
/// so a VTXO locked by any other hash can never be unlocked.
fn check_vtxo_fails_hash_lock(
	funding_tx: &Transaction,
	vtxo: &Vtxo<Full>,
	unlock_hash: UnlockHash,
) -> anyhow::Result<()> {
	// validate() below short-circuits at the terminal hash-locked transition
	// before the point-vs-genesis checksum runs; call validate_unsigned first
	// so a forged point is caught before forfeit signatures are sent.
	vtxo.validate_unsigned(funding_tx).with_context(|| format!(
		"new VTXO {} failed unsigned validation", vtxo.id(),
	))?;

	match vtxo.validate(funding_tx) {
		// NB delegated participations from rounds that predate the v1
		// hashlock clauses have leaves with the v0 transition, so both
		// versions are acceptable here
		Err(VtxoValidationError::GenesisTransition {
			genesis_idx, genesis_len, transition_kind, ..
		}) if genesis_idx + 1 == genesis_len
			&& (transition_kind == TransitionKind::HashLockedCosigned.as_str()
				|| transition_kind == TransitionKind::HashLockedCosigned_v0.as_str()) => {},
		Ok(()) => bail!("new un-unlocked VTXO should fail validation but doesn't: {}",
			vtxo.serialize_hex(),
		),
		Err(e) => bail!("new VTXO {} failed validation: {:#}", vtxo.id(), e),
	}

	ensure!(vtxo.unlock_hash() == Some(unlock_hash),
		"new VTXO {} is locked by unlock hash {:?}, expected {}",
		vtxo.id(), vtxo.unlock_hash(), unlock_hash,
	);

	Ok(())
}

/// The minimum expiry height that leaves us enough room for a unilateral
/// exit from the current chain tip.
///
/// The exit margin is counted twice: worst case the server withholds the
/// unlock preimage after we forfeit, so we first have to exit the old VTXOs
/// to force the preimage out through the forfeit claim (within exit_delta),
/// and then still exit the new VTXOs before they expire.
fn min_exitable_output_vtxo_expiry_height(
	tip: BlockHeight,
	exit_margin: BlockDelta,
	exit_delta: BlockDelta,
) -> BlockHeight {
	tip + exit_margin * 2 + exit_delta
}

/// Check that each VTXO's expiry leaves us enough room for a unilateral
/// exit from the current chain tip.
///
/// `input_exit_delta` is the exit delta of the input VTXOs
fn check_output_vtxos_exitable(
	vtxos: &[Vtxo<Full>],
	tip: BlockHeight,
	exit_margin: BlockDelta,
	max_input_exit_delta: BlockDelta,
) -> anyhow::Result<()> {
	let min_expiry_height = min_exitable_output_vtxo_expiry_height(tip, exit_margin, max_input_exit_delta);
	for vtxo in vtxos {
		ensure!(vtxo.expiry_height() >= min_expiry_height,
			"VTXO {} expires at height {}, which doesn't leave us room for a \
			unilateral exit (tip {}, exit margin {})",
			vtxo.id(), vtxo.expiry_height(), tip, exit_margin,
		);
	}
	Ok(())
}

fn check_round_matches_participation(
	part: &RoundParticipation,
	unlock_hash: UnlockHash,
	new_vtxos: &[Vtxo<Full>],
	funding_tx: &Transaction,
	ark_info: &ArkInfo,
	scheduled_height: Option<BlockHeight>,
	tip: BlockHeight,
	exit_margin: BlockDelta,
) -> anyhow::Result<()> {
	ensure!(new_vtxos.len() == part.outputs.len(),
		"unexpected number of VTXOs: got {}, expected {}", new_vtxos.len(), part.outputs.len(),
	);

	// Every output we forfeit inputs for must be a distinct VTXO: identical
	// requests are distinct leaves in the tree, so a duplicate here means the
	// server withheld one of our leaves.
	for (idx, vtxo) in new_vtxos.iter().enumerate() {
		ensure!(new_vtxos[idx + 1..].iter().all(|v| v.id() != vtxo.id()),
			"server delivered duplicate VTXO {}", vtxo.id(),
		);
	}

	// We have two requirements on the outputs:
	// - if we asked for a scheduled height, we want the server to respect it
	// - if our inputs are not expired yet, we want the output VTXOs to be exitable
	let expired_inputs = part.inputs.iter().all(|v| v.expiry_height() <= tip);
	let max_input_exit_delta = part.inputs.iter().map(|v| v.exit_delta()).max()
		.expect("min one input");
	let min_exitable = min_exitable_output_vtxo_expiry_height(tip, exit_margin, max_input_exit_delta);
	let min_scheduled = scheduled_height.map(|h| h + BlockDelta::new(1));
	let min_expiry_height = match (expired_inputs, min_scheduled) {
		(false, Some(h)) => h.max(min_exitable),
		(false, None) => min_exitable,
		(true, Some(h)) => h,
		(true, None) => BlockHeight::ZERO,
	};

	for (vtxo, req) in new_vtxos.iter().zip(&part.outputs) {
		ensure!(vtxo.amount() == req.amount,
			"unexpected VTXO amount: got {}, expected {}", vtxo.amount(), req.amount,
		);
		ensure!(*vtxo.policy() == req.policy,
			"unexpected VTXO policy: got {:?}, expected {:?}", vtxo.policy(), req.policy,
		);

		// The server chose these tree-level parameters; make sure they match
		// what we expect before we forfeit our inputs in exchange.
		validate_vtxo_tree_params(
			vtxo.server_pubkey(), vtxo.exit_delta(), vtxo.expiry_height(),
			ark_info.server_pubkey, ark_info.vtxo_exit_delta, min_expiry_height,
		)?;

		// We accept the VTXO if only the hArk transition (last) failure happens
		check_vtxo_fails_hash_lock(funding_tx, vtxo, unlock_hash)?;
	}

	Ok(())
}

/// Check the confirmation status of a funding tx
///
/// Returns true if the funding tx is confirmed deeply enough for us to accept it.
/// The required number of confirmations depends on the wallet's configuration.
///
/// Returns false if the funding tx seems valid but not confirmed yet.
///
/// Returns an error if the chain source fails or if we can't submit the tx to the
/// mempool, suggesting it might be double spent.
async fn check_funding_tx_confirmations(
	wallet: &Wallet,
	funding_txid: Txid,
	funding_tx: &Transaction,
) -> anyhow::Result<bool> {
	let tip = wallet.inner.chain.tip().await.context("chain source error")?;
	let conf_height = tip.saturating_sub(wallet.inner.config.round_tx_required_confirmations) + BlockDelta::new(1);
	let tx_status = wallet.inner.chain.tx_status(funding_txid).await.context("chain source error")?;
	trace!("Round funding tx {} confirmation status: {:?} (tip={})",
		funding_txid, tx_status, tip,
	);
	match tx_status {
		TxStatus::Confirmed(b) if b.height <= conf_height => Ok(true),
		TxStatus::Mempool | TxStatus::Confirmed(_) => {
			if wallet.inner.config.round_tx_required_confirmations == BlockDelta::ZERO {
				debug!("Accepting round funding tx without confirmations because of configuration");
				Ok(true)
			} else {
				trace!("Hark round funding tx not confirmed (deep enough) yet: {:?}", tx_status);
				Ok(false)
			}
		},
		TxStatus::NotFound => {
			// let's try to submit it to our mempool
			//TODO(stevenroose) change this to an explicit "testmempoolaccept" so that we can
			// reliably distinguish the cases of our chain source having issues and the tx
			// actually being rejected which suggests the round was double-spent
			if let Err(e) = wallet.inner.chain.broadcast_tx(&funding_tx).await {
				Err(anyhow!("hark funding tx {} server sent us is rejected by mempool (hex={}): {:#}",
					funding_txid, serialize_hex(funding_tx), e,
				))
			} else {
				trace!("hark funding tx {} was not in mempool but we broadcast it", funding_txid);
				Ok(false)
			}
		},
	}
}

enum HarkProgressResult {
	RoundPending,
	RoundNotFound,
	/// A scheduled participation got its movement. Store the state, then
	/// progress it again to lock the inputs.
	MovementCreated,
	FundingTxUnconfirmed {
		funding_txid: Txid,
	},
	/// The round is issued and confirmed, and its new VTXOs match our participation
	Issued {
		funding_tx: Transaction,
		new_vtxos: Vec<Vtxo<Full>>,
	},
}

/// The action that owns the movement of the delegated refresh with this
/// unlock hash.
fn delegated_refresh_action_id(unlock_hash: UnlockHash) -> String {
	format!("delegated_refresh.{}", unlock_hash)
}

async fn submit_delegated_round(
	srv: &mut ServerConnection,
	request: protos::RoundParticipationRequest,
) -> anyhow::Result<UnlockHash> {
	let response = srv.client.submit_round_participation(request).await
		.context("error submitting round participation to server")?.into_inner();
	UnlockHash::from_bytes(response.unlock_hash).context("invalid unlock hash from server")
}

async fn progress_attempt(
	state: &mut AttemptState,
	wallet: &Wallet,
	part: &RoundParticipation,
	event: &RoundEvent,
) -> AttemptProgressResult {
	// we will match only the states and messages required to make progress,
	// all else we ignore, except an unexpected finish

	match (state, event) {

		(
			AttemptState::AwaitingUnsignedVtxoTree { cosign_keys, unlock_hash },
			RoundEvent::VtxoProposal(e),
		) => {
			trace!("Received VtxoProposal: {:#?}", e);

			// Missing nonces means we restarted before signing —
			// abandon the attempt rather than reuse on retry.
			let secret_nonces = if let Some(first) = cosign_keys.first() {
				match wallet.inner.round_secret_nonces.take(&first.public_key()) {
					Some(n) => n,
					None => return AttemptProgressResult::Failed(anyhow!(
						"secret cosign nonces unavailable (likely after a restart); \
						 abandoning round attempt to avoid nonce reuse",
					)),
				}
			} else {
				vec![]
			};

			match sign_vtxo_tree(
				wallet,
				part,
				&cosign_keys,
				secret_nonces,
				&e.unsigned_round_tx,
				&e.vtxos_spec,
				&e.cosign_agg_nonces,
				*unlock_hash,
			).await {
				Ok(()) => {
					AttemptProgressResult::Updated {
						new_state: AttemptState::AwaitingFinishedRound {
							unsigned_round_tx: e.unsigned_round_tx.clone(),
							vtxos_spec: e.vtxos_spec.clone(),
							unlock_hash: *unlock_hash,
						},
					}
				},
				Err(e) => {
					trace!("Error signing VTXO tree: {:#}", e);
					AttemptProgressResult::Failed(e)
				},
			}
		},

		(
			AttemptState::AwaitingFinishedRound { unsigned_round_tx, vtxos_spec, unlock_hash },
			RoundEvent::Finished(RoundFinished { cosign_sigs, signed_round_tx, .. }),
		) => {
			if unsigned_round_tx.compute_txid() != signed_round_tx.compute_txid() {
				return AttemptProgressResult::Failed(anyhow!(
					"signed funding tx ({}) doesn't match tx received before ({})",
					signed_round_tx.compute_txid(), unsigned_round_tx.compute_txid(),
				));
			}

			if let Err(e) = wallet.inner.chain.broadcast_tx(&signed_round_tx).await {
				warn!("Failed to broadcast signed round tx: {:#}", e);
			}

			match construct_new_vtxos(
				part, unsigned_round_tx, vtxos_spec, cosign_sigs, *unlock_hash,
			).await {
				Ok(v) => AttemptProgressResult::Finished {
					funding_tx: signed_round_tx.clone(),
					vtxos: v,
					unlock_hash: *unlock_hash,
				},
				Err(e) => AttemptProgressResult::Failed(anyhow!(
					"failed to construct new VTXOs for round: {:#}", e,
				)),
			}
		},

		(state, RoundEvent::Finished(RoundFinished { .. })) => {
			AttemptProgressResult::Failed(anyhow!(
				"unexpectedly received a finished round while we were in state {}",
				state.kind(),
			))
		},

		(state, _) => {
			trace!("Ignoring round event {} in state {}", event.kind(), state.kind());
			AttemptProgressResult::NotUpdated
		},
	}
}

async fn sign_vtxo_tree(
	wallet: &Wallet,
	participation: &RoundParticipation,
	cosign_keys: &[Keypair],
	secret_nonces: Vec<Vec<SecretNonce>>,
	unsigned_round_tx: &Transaction,
	vtxo_tree: &VtxoTreeSpec,
	cosign_agg_nonces: &[musig::AggregatedNonce],
	unlock_hash: UnlockHash,
) -> anyhow::Result<()> {
	let (mut srv, ark_info) = wallet.require_server().await.context("server not available")?;

	let vtxos_utxo = OutPoint::new(unsigned_round_tx.compute_txid(), ROUND_TX_VTXO_TREE_VOUT);

	// Validate the tree. We expect new VTXOs to be within a buffer from
	// expected vtxo lifetime.
	let tip = wallet.inner.chain.tip().await.context("chain source error")?;
	let min_expiry_height = (tip + ark_info.vtxo_lifetime)
		.saturating_sub(VTXO_EXPIRY_HEIGHT_BUFFER);
	validate_vtxo_tree_params(
		vtxo_tree.server_pubkey, vtxo_tree.exit_delta, vtxo_tree.expiry_height,
		ark_info.server_pubkey, ark_info.vtxo_exit_delta, min_expiry_height,
	)?;

	// Check that the proposal contains our inputs.
	let mut my_vtxos = participation.outputs.iter().collect::<Vec<_>>();
	for vtxo_req in vtxo_tree.iter_vtxos() {
		if let Some(i) = my_vtxos.iter().position(|v| {
			v.policy == vtxo_req.vtxo.policy && v.amount == vtxo_req.vtxo.amount
		}) {
			my_vtxos.swap_remove(i);
		}
	}
	if !my_vtxos.is_empty() {
		bail!("server didn't include all of our vtxos, missing: {:?}", my_vtxos);
	}

	let unsigned_vtxos = vtxo_tree.clone().into_unsigned_tree(vtxos_utxo);
	trace!("Sending vtxo signatures to server...");
	let leaf_idxs = unsigned_vtxos.spec.leaf_idxs_for_participation(
		unlock_hash, participation.outputs.iter().map(|o| o),
	).context("our outputs not part of tree")?;
	// Sequential: SecretNonce is consume-once and not Clone, so we move
	// one Vec<SecretNonce> into cosign_branch per output. Going parallel
	// would require sharing the server connection across futures, which
	// isn't worth the complexity for a per-output RPC.
	for ((leaf_idx, key), sec) in leaf_idxs.into_iter().zip(cosign_keys).zip(secret_nonces) {
		let part_sigs = unsigned_vtxos.cosign_branch(
			&cosign_agg_nonces, leaf_idx, key, sec,
		).context("failed to cosign branch: our request not part of tree")?;

		info!("Sending {} partial vtxo cosign signatures for pk {}",
			part_sigs.len(), key.public_key(),
		);

		srv.client.provide_vtxo_signatures(protos::VtxoSignaturesRequest {
			pubkey: key.public_key().serialize().to_vec(),
			signatures: part_sigs.iter().map(|s| s.serialize().to_vec()).collect(),
		}).await.context("error sending vtxo signatures")?;
	}
	trace!("Done sending vtxo signatures to server");

	Ok(())
}

async fn construct_new_vtxos(
	participation: &RoundParticipation,
	unsigned_round_tx: &Transaction,
	vtxo_tree: &VtxoTreeSpec,
	vtxo_cosign_sigs: &[schnorr::Signature],
	unlock_hash: UnlockHash,
) -> anyhow::Result<Vec<Vtxo<Full>>> {
	let round_txid = unsigned_round_tx.compute_txid();
	let vtxos_utxo = OutPoint::new(round_txid, ROUND_TX_VTXO_TREE_VOUT);
	let vtxo_tree = vtxo_tree.clone().into_unsigned_tree(vtxos_utxo);

	// Validate the vtxo tree and cosign signatures.
	if vtxo_tree.verify_cosign_sigs(&vtxo_cosign_sigs).is_err() {
		// bad server!
		bail!("Received incorrect vtxo cosign signatures from server");
	}

	let signed_vtxos = vtxo_tree
		.into_signed_tree(vtxo_cosign_sigs.to_vec())
		.into_cached_tree();

	let mut expected_vtxos = participation.outputs.iter().collect::<Vec<_>>();
	let total_nb_expected_vtxos = expected_vtxos.len();

	let mut new_vtxos = vec![];
	for (idx, req) in signed_vtxos.spec.spec.vtxos.iter().enumerate() {
		// Leaves locked by another unlock hash are not ours, even when their
		// policy and amount match one of our outputs.
		if req.unlock_hash != unlock_hash {
			continue;
		}
		if let Some(expected_idx) = expected_vtxos.iter().position(|r| **r == req.vtxo) {
			let vtxo = signed_vtxos.build_vtxo(idx);

			// validate the received vtxos
			// This is more like a sanity check since we crafted them ourselves.
			check_vtxo_fails_hash_lock(unsigned_round_tx, &vtxo, unlock_hash)
				.context("constructed invalid vtxo from tree")?;

			info!("New VTXO from round: {} ({}, {})",
				vtxo.id(), vtxo.amount(), vtxo.policy_type(),
			);

			new_vtxos.push(vtxo);
			expected_vtxos.swap_remove(expected_idx);
		}
	}

	if !expected_vtxos.is_empty() {
		if expected_vtxos.len() == total_nb_expected_vtxos {
			// we must have done something wrong
			bail!("None of our VTXOs were present in round!");
		} else {
			bail!("Server included some of our VTXOs but not all: {} missing: {:?}",
				expected_vtxos.len(), expected_vtxos,
			);
		}
	}
	Ok(new_vtxos)
}

//TODO(stevenroose) should be made idempotent
async fn persist_round_success(
	wallet: &Wallet,
	participation: &RoundParticipation,
	movement_id: Option<MovementId>,
	new_vtxos: &[Vtxo<Full>],
	funding_tx: &Transaction,
) -> anyhow::Result<()> {
	debug!("Persisting newly finished round. {} new vtxos, movement ID {:?}",
		new_vtxos.len(), movement_id,
	);

	// we first try all actions that need to happen and only afterwards return errors
	// so that we achieve maximum success

	// Spend the inputs before storing the outputs: in between, the balance
	// misses these sats for a moment rather than counting them twice.
	// The server completed the round, so the inputs are forfeited whatever
	// state the wallet has for them locally. A recovered wallet can hold
	// them in any state.
	let input_ids = participation.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
	let spent_result = wallet.inner.db.steal_lock_to_spent(&input_ids).await
		.context("failed to mark input VTXOs as spent");
	let store_result = wallet.store_spendable_vtxos(new_vtxos).await
		.context("failed to store new VTXOs");
	let update_result = if let Some(mid) = movement_id {
		wallet.inner.movements.finish_movement_with_update(
			mid,
			MovementStatus::Successful,
			MovementUpdate::new()
				.produced_vtxos(new_vtxos)
				.metadata([("funding_txid".into(), serde_json::to_value(funding_tx.compute_txid())?)]),
		).await.context("failed to mark movement as finished")
	} else {
		Ok(())
	};

	store_result?;
	spent_result?;
	update_result?;

	Ok(())
}

async fn persist_round_failure(
	wallet: &Wallet,
	participation: &RoundParticipation,
	movement_id: Option<MovementId>,
) -> anyhow::Result<()> {
	persist_round_end(wallet, participation, movement_id, MovementStatus::Failed).await
}

/// Like [persist_round_failure], but the movement ends canceled.
async fn persist_round_cancelation(
	wallet: &Wallet,
	participation: &RoundParticipation,
	movement_id: Option<MovementId>,
) -> anyhow::Result<()> {
	persist_round_end(wallet, participation, movement_id, MovementStatus::Canceled).await
}

async fn persist_round_end(
	wallet: &Wallet,
	participation: &RoundParticipation,
	movement_id: Option<MovementId>,
	status: MovementStatus,
) -> anyhow::Result<()> {
	debug!("Attempting to persist the end ({:?}) of a round with the movement ID {:?}",
		status, movement_id,
	);
	#[allow(deprecated)]
	let holder = movement_id.map(|id| VtxoLockHolder::Movement { id });
	// Inputs the round never locked, or that another operation holds by now,
	// are skipped: `unlock_vtxos` only releases what this holder locked.
	let unlock_result = wallet.unlock_vtxos(
		&participation.inputs, holder,
	).await;
	let finish_result = if let Some(movement_id) = movement_id {
		wallet.inner.movements.finish_movement(movement_id, status).await
	} else {
		Ok(())
	};
	if let Err(e) = &finish_result {
		error!("Failed to mark movement as failed: {:#}", e);
	}
	match (unlock_result, finish_result) {
		(Ok(()), Ok(())) => Ok(()),
		(Err(e), _) => Err(e),
		(_, Err(e)) => Err(anyhow!("Failed to mark movement as failed: {:#}", e)),
	}
}

async fn update_funding_txid(
	wallet: &Wallet,
	movement_id: MovementId,
	funding_txid: Txid,
) -> anyhow::Result<()> {
	wallet.inner.movements.update_movement(
		movement_id,
		MovementUpdate::new()
			.metadata([("funding_txid".into(), serde_json::to_value(&funding_txid)?)])
	).await.context("Unable to update funding txid of round")
}

/// In-memory store for MuSig2 secret cosign nonces used during round
/// signing. Entries are keyed by the first cosign pubkey of each round
/// attempt — that pubkey is freshly generated in `start_attempt`,
/// uniquely identifies the attempt within a process, and is reachable
/// from the persisted `AttemptState::AwaitingUnsignedVtxoTree`.
///
/// Nonces never touch disk: persisting them risks signing twice with
/// the same nonce, which is unsafe with MuSig2.
#[derive(Default)]
pub struct RoundSecretNonces {
	inner: parking_lot::Mutex<HashMap<bitcoin::secp256k1::PublicKey, Vec<Vec<SecretNonce>>>>,
}

impl RoundSecretNonces {
	pub fn new() -> Self {
		Self { inner: parking_lot::Mutex::new(HashMap::new()) }
	}

	/// Insert nonces under the given key, replacing any previous entry.
	pub fn stash(
		&self,
		first_cosign_pubkey: bitcoin::secp256k1::PublicKey,
		nonces: Vec<Vec<SecretNonce>>,
	) {
		self.inner.lock().insert(first_cosign_pubkey, nonces);
	}

	/// Remove and return the nonces stashed under the given key.
	/// `None` after a process restart or if the entry was never stashed.
	pub fn take(
		&self,
		first_cosign_pubkey: &bitcoin::secp256k1::PublicKey,
	) -> Option<Vec<Vec<SecretNonce>>> {
		self.inner.lock().remove(first_cosign_pubkey)
	}

	/// Drop the entry under the given key without returning its
	/// contents. Use when a stashed attempt is being replaced by a new
	/// one and its key would otherwise be unreachable.
	pub fn forget(&self, first_cosign_pubkey: &bitcoin::secp256k1::PublicKey) {
		self.inner.lock().remove(first_cosign_pubkey);
	}
}

impl Wallet {
	/// Load and lock a single given round state (by id), waiting for the lock.
	///
	/// Returns `Some(state)` if the round state is found and locked, `None`
	/// if it is not found after acquiring the lock.
	pub async fn lock_wait_round_state(&self, id: RoundStateId) -> anyhow::Result<Option<StoredRoundState>> {
		let guard = self.inner.lock_manager.lock(
			&format!("{}.round.{}", self.fingerprint(), id),
			ROUND_LOCK_TIMEOUT,
		).await.with_context(|| format!(
			"failed to lock round state {} (wallet {})",
			id, self.fingerprint(),
		))?;

		if let Some(state) = self.inner.db.get_round_state_by_id(id).await? {
			return Ok(Some(state.lock(guard)));
		}

		Ok(None)
	}

	/// Load and lock one round state by id, without waiting.
	///
	/// Returns `None` when the state is gone or another holder has it, which
	/// a caller making opportunistic progress skips.
	async fn try_lock_round_state(
		&self,
		id: RoundStateId,
	) -> anyhow::Result<Option<StoredRoundState>> {
		let guard = match self.inner.lock_manager.try_lock(
			&format!("{}.round.{}", self.fingerprint(), id),
		).await? {
			Some(g) => g,
			None => return Ok(None),
		};

		Ok(self.inner.db.get_round_state_by_id(id).await?.map(|s| s.lock(guard)))
	}

	/// Ask the server when the next round is scheduled to start
	pub async fn next_round_start_time(&self) -> anyhow::Result<SystemTime> {
		let (mut srv, _) = self.require_server().await?;
		let ts = srv.client.next_round_time(protos::Empty {}).await?.into_inner().timestamp;
		Ok(UNIX_EPOCH.checked_add(Duration::from_secs(ts)).context("invalid timestamp")?)
	}

	/// Point a round movement at the inputs and amounts of the participation
	/// it now stands for, after that participation was shrunk.
	async fn sync_movement_to_participation(
		&self,
		movement_id: MovementId,
		participation: &RoundParticipation,
	) -> anyhow::Result<()> {
		let update = participation.to_movement_update()?
			.replace_consumed_vtxos(&participation.inputs);
		self.inner.movements.update_movement(movement_id, update).await
			.context("failed to update movement after shrinking participation")?;
		Ok(())
	}

	pub(crate) async fn check_inputs_spendable(&self, inputs: &[VtxoId]) -> anyhow::Result<()> {
		for input in inputs.iter() {
			let vtxo = self.get_vtxo_by_id(*input).await
				.context("error loading round input VTXO")?;
			if vtxo.state.kind() != VtxoStateKind::Spendable {
				bail!("input VTXO {} is not spendable (state: {})",
					input, vtxo.state.kind(),
				);
			}
		}
		Ok(())
	}

	/// Start a new round participation
	///
	/// Stores the participation intent in the db. The input VTXOs are only
	/// locked once a round attempt starts, so an abandoned participation
	/// never leaves VTXOs locked.
	///
	/// ### Return
	///
	/// - By default, the returned state will be locked to prevent race conditions.
	/// To unlock the state, [StoredRoundState::unlock()] can be called.
	pub async fn join_next_round(
		&self,
		participation: RoundParticipation,
		movement_kind: Option<RoundMovement>,
	) -> anyhow::Result<StoredRoundState> {
		let ark_info = self.require_ark_info().await?;
		check_participation_limits(&participation, &ark_info)?;
		let input_ids = participation.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();

		// The inputs are only locked at attempt start; here they must just
		// be spendable.
		self.check_inputs_spendable(&input_ids).await?;

		let movement = if let Some(kind) = movement_kind {
			Some(self.inner.movements.new_guarded_movement_with_update(
				Subsystem::ROUND,
				kind.to_string(),
				OnDropStatus::Failed,
				participation.to_movement_update()?
			).await?)
		} else {
			None
		};
		let movement_id = movement.as_ref().map(|m| m.id());
		let state = RoundState::new_interactive(participation, movement_id);

		match (async || {
			let id = self.inner.db.store_round_state(&state).await?;
			Ok(self.lock_wait_round_state(id).await?
				.context("failed to lock fresh round state")?)
		})().await {
			Ok(state) => {
				if let Some(mut m) = movement {
					m.stop();
				}
				Ok(state)
			},
			Err(e) => {
				if let Some(mut m) = movement {
					m.fail().await.context("failed to mark movement as failed")?;
				}
				Err(e)
			},
		}
	}

	/// Join a round in delegated mode.
	///
	/// When `scheduled_height` is set, the server won't include the participation in a round
	/// before the chain tip reaches it. When `None`, it is eligible for the next round (see
	/// [Wallet::join_next_round_delegated]).
	///
	/// The inputs stay spendable until a round attempt starts, so
	/// [Wallet::pending_round_input_vtxos] does not list them. If the server holds an older
	/// pending participation with one of the same inputs, this submission replaces it, and
	/// the round state of the older one fails on its next sync. To see which VTXOs already
	/// have a pending participation, read the inputs of [Wallet::pending_round_states].
	pub async fn join_delegated_round(
		&self,
		participation: RoundParticipation,
		movement_kind: Option<RoundMovement>,
		scheduled_height: Option<BlockHeight>,
	) -> anyhow::Result<StoredRoundState<Unlocked>> {
		if self.config().daemon_auto_refresh && movement_kind.is_none() && scheduled_height.is_some() {
			// Upstream schedules are invisible and leave their original inputs
			// spendable until issue. Caller-authorized refreshes still use the
			// durable Keychat submission path below.
			let ids = participation.inputs.iter().map(|input| input.id()).collect::<Vec<_>>();
			self.check_inputs_spendable(&ids).await?;
			let (mut srv, request) = self.prepare_delegated_round(&participation, scheduled_height).await?;
			let unlock_hash = submit_delegated_round(&mut srv, request).await?;
			let mut state = RoundState::new_delegated(participation, unlock_hash, scheduled_height, None);
			state.scheduled_waiting = true;
			let id = self.inner.db.store_round_state(&state).await?;
			return Ok(StoredRoundState::new(id, state));
		}
		self.join_delegated_round_identified(participation, movement_kind, scheduled_height, None).await
	}

	/// Attach caller authorization atomically to the original movement, before any RPC.
	pub async fn join_delegated_round_identified(
		&self, participation: RoundParticipation, movement_kind: Option<RoundMovement>,
		scheduled_height: Option<BlockHeight>, operation_id: Option<&str>,
	) -> anyhow::Result<StoredRoundState<Unlocked>> {
		// Creation and the false -> started send boundary share the same
		// admission as recovery/exit; reconciliation must not cancel a sender
		// that is still preparing its original RPC.
		let _guard = self.refresh_recovery_lock().await?;
		// A canceled preparation must retain exact terms and proof that no
		// submission RPC began, even before input registration or locking.
		let mut update = participation.to_movement_update()?.metadata([
			("keychat_refresh_safety_version".to_owned(), serde_json::json!(1)),
			("keychat_refresh_forfeit_started".to_owned(), serde_json::json!(false)),
			("keychat_refresh_rpc_started".to_owned(), serde_json::json!(false)),
			("delegated_participation".to_owned(), serde_json::json!(&participation)),
			("scheduled_height".to_owned(), serde_json::json!(scheduled_height)),
			("keychat_scheduled_refresh".to_owned(), serde_json::json!(scheduled_height.is_some() && operation_id.is_some())),
		]);
		if let Some(id) = operation_id {
			anyhow::ensure!(!id.is_empty(), "empty refresh authorization id");
			update = update.metadata([
				("keychat_refresh_operation".to_owned(), serde_json::json!(id)),
			]);
		}
		let kind = movement_kind.unwrap_or(RoundMovement::Refresh).to_string();
		let mut movement = if let Some(operation_id) = operation_id {
			let id = self.inner.movements.get_or_create_movement_with_action(
				Subsystem::ROUND, kind, &format!("keychat-refresh:{operation_id}"), update,
			).await?;
			let persisted = self.inner.db.get_movement_by_id(id).await?;
			if persisted.status != MovementStatus::Pending ||
				persisted.metadata.get("keychat_refresh_rpc_started").and_then(|v| v.as_bool()) != Some(false) {
				return Err(crate::RefreshSubmissionRecoveryRequired { movement_id: id }.into());
			}
			crate::movement::manager::MovementGuard::new(id, self.inner.movements.clone(), OnDropStatus::Failed)
		} else {
			// Reuse the atomic creation writer without assigning automatic
			// authorization. Every manual invocation gets its own movement.
			let action_id = format!("keychat-refresh-manual:{}", rand::random::<[u8; 32]>().as_hex());
			let id = self.inner.movements.get_or_create_movement_with_action(
				Subsystem::ROUND, kind, &action_id, update,
			).await?;
			crate::movement::manager::MovementGuard::new(id, self.inner.movements.clone(), OnDropStatus::Failed)
		};
		let movement_id = movement.id();
		// Cancellation may happen after remote acceptance. Keep the durable
		// movement pending until rejection or round completion is established.
		movement.stop();
		match self.join_delegated_round_inner_locked(participation, movement_id, scheduled_height).await {
			Ok(state) => Ok(state),
			Err(e) => {
				if e.downcast_ref::<crate::RefreshSubmissionRecoveryRequired>().is_none() {
					movement.fail().await.context("error marking movement as failed")?;
				}
				Err(e)
			},
		}
	}

	/// Join the next delegated round, i.e. [Wallet::join_delegated_round] with no scheduled
	/// height, so the participation is eligible for the very next round.
	pub async fn join_next_round_delegated(
		&self,
		participation: RoundParticipation,
		movement_kind: Option<RoundMovement>,
	) -> anyhow::Result<StoredRoundState<Unlocked>> {
		self.join_delegated_round(participation, movement_kind, None).await
	}

	/// Join a round in delegated mode.
	///
	/// When `scheduled_height` is set, the server won't include the participation in a round
	/// before the chain tip reaches it. When `None`, it is eligible for the next round.
	async fn join_delegated_round_inner_locked(
		&self,
		participation: RoundParticipation,
		movement_id: MovementId,
		scheduled_height: Option<BlockHeight>,
	) -> anyhow::Result<StoredRoundState<Unlocked>> {
		let persisted = self.inner.db.get_movement_by_id(movement_id).await?;
		if persisted.status != MovementStatus::Pending
			|| persisted.metadata.get("keychat_refresh_exit_intent").and_then(|v| v.as_bool()) == Some(true)
			|| persisted.metadata.get("keychat_refresh_forfeit_started").and_then(|v| v.as_bool()) == Some(true)
			|| persisted.metadata.contains_key("delegated_round_state")
			|| (persisted.metadata.get("keychat_refresh_rpc_started").and_then(|v| v.as_bool()) == Some(true)
				&& persisted.metadata.get("refresh_submission_rejected").and_then(|v| v.as_bool()) != Some(true)) {
			return Err(crate::RefreshSubmissionRecoveryRequired { movement_id }.into());
		}
		let (mut srv, request) = self.prepare_delegated_round(&participation, scheduled_height).await?;

		let ids = participation.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
		// Persist exact terms before obtaining inputs. A crash at either step
		// leaves a scoped pending movement, never spendable ambiguous funds.
		self.inner.movements.patch_metadata(movement_id, &serde_json::json!({
			"refresh_submission_rejected": false,
			"delegated_participation": &participation,
			"scheduled_height": scheduled_height,
		})).await?;
		self.lock_vtxos(&ids, Some(movement_id.into())).await?;

		// Persist the send boundary before the RPC. Missing/true is never proof
		// of non-submission, even when the caller times out.
		self.inner.movements.patch_metadata(movement_id, &serde_json::json!({
			"keychat_refresh_rpc_started": true,
		})).await.map_err(|_| crate::RefreshSubmissionRecoveryRequired { movement_id })?;
		// From this point every uncertain result must keep the reservation.
		let submitted = async {
			let unlock_hash = submit_delegated_round(&mut srv, request).await?;

			let mut state = RoundState::new_delegated(
				participation, unlock_hash, scheduled_height, Some(movement_id),
			);
			state.scheduled_waiting = scheduled_height.is_some()
				&& persisted.metadata.get("keychat_refresh_operation").and_then(|v| v.as_str()).is_some();

			info!("ArkRefresh event=server_accepted movement={} target_height={:?} inputs={} local_saved=false", movement_id, scheduled_height, state.participation.inputs.len());

			// Retain the server response even if the subsequent round write fails.
			self.inner.movements.patch_metadata(movement_id, &serde_json::json!({
				"delegated_round_state": crate::persist::models::SerdeRoundState::from(&state),
				"keychat_scheduled_refresh_waiting": state.is_scheduled_waiting(),
				"keychat_scheduled_next_check": SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs().saturating_add(6 * 60 * 60),
			})).await?;
			let id = self.inner.db.store_round_state(&state).await?;
			info!("ArkRefresh event=checkpoint_saved movement={} target_height={:?} inputs={} waiting={}", movement_id, scheduled_height, state.participation.inputs.len(), state.is_scheduled_waiting());
			Ok(StoredRoundState::new(id, state))
		}.await;
		match submitted {
			Ok(state) => Ok(state),
			Err(error) => {
				warn!("ArkRefresh event=submission_unresolved movement={} target_height={:?} explicit_input_rejection={}", movement_id, scheduled_height, !crate::utils::rejected_vtxos_from_error(&error).is_empty());
				// A typed input rejection is authoritative non-acceptance. A
				// timeout, transport error or malformed response is not.
				if !crate::utils::rejected_vtxos_from_error(&error).is_empty() {
					self.unlock_vtxos(&ids, Some(movement_id.into())).await
						.map_err(|_| crate::RefreshSubmissionRecoveryRequired { movement_id })?;
					self.inner.movements.patch_metadata(movement_id, &serde_json::json!({
						"refresh_submission_rejected": true,
					})).await.map_err(|_| crate::RefreshSubmissionRecoveryRequired { movement_id })?;
					Err(error)
				} else {
					Err(crate::RefreshSubmissionRecoveryRequired { movement_id }.into())
				}
			}
		}
	}

	async fn prepare_delegated_round(
		&self,
		participation: &RoundParticipation,
		scheduled_height: Option<BlockHeight>,
	) -> anyhow::Result<(ServerConnection, protos::RoundParticipationRequest)> {
		let (srv, ark_info) = self.require_server().await?;
		check_participation_limits(participation, &ark_info)?;

		// Get mailbox identifier for VTXO delivery
		let unblinded_mailbox_id = self.mailbox_identifier();

		// Register VTXO transaction chains with server before round participation
		self.register_vtxo_transactions_with_server(&participation.inputs).await
			.context("failed to register input vtxo transactions with server")?;

		// Generate attestations for input vtxos
		let mut input_vtxos = Vec::with_capacity(participation.inputs.len());
		for vtxo in participation.inputs.iter() {
			let keypair = self.get_vtxo_key(vtxo).await
				.context("failed to get vtxo keypair")?;
			input_vtxos.push(protos::InputVtxo {
				vtxo_id: vtxo.id().to_bytes().to_vec(),
				attestation: {
					let attestation = DelegatedRoundParticipationAttestation::new(
						vtxo.id(), &participation.outputs, &keypair,
					);
					attestation.serialize()
				},
			});
		}

		// Build proto VtxoRequests
		let vtxo_requests = participation.outputs.iter()
			.map(|req|
				protos::VtxoRequest {
					policy: req.policy.serialize(),
					amount: req.amount.to_sat(),
			})
			.collect::<Vec<_>>();

		Ok((srv, protos::RoundParticipationRequest {
			input_vtxos,
			vtxo_requests,
			unblinded_mailbox_id: Some(unblinded_mailbox_id.serialize()),
			scheduled_height: scheduled_height.map(BlockHeight::to_u32),
		}))
	}

	/// Rebuild a delegated round participation the wallet has no local state
	/// for, e.g. after a recovery from seed, and store it so the next sync
	/// continues it.
	///
	/// Only returns an error on transient failures (server, chain or
	/// database), so retrying can succeed. Invalid participation data from
	/// the server is logged and the recovery abandoned without error,
	/// because a retry would receive the same data again.
	pub(crate) async fn recover_delegated_participation(
		&self,
		unlock_hash: UnlockHash,
	) -> anyhow::Result<()> {
		for state in self.pending_round_states().await? {
			if state.state().unlock_hash() == Some(unlock_hash) {
				return Ok(());
			}
		}

		let (mut srv, ark_info) = self.require_server().await?;
		let resp = match srv.client.round_participation_status(
			protos::RoundParticipationStatusRequest {
				unlock_hash: unlock_hash.to_byte_array().to_vec(),
				attestation: RoundParticipationStatusAttestation::new(
					unlock_hash, &self.mailbox_keypair(),
				).serialize(),
			},
		).await {
			Ok(resp) => resp.into_inner(),
			Err(err) if err.code() == tonic::Code::NotFound => {
				info!("Server has no round participation with unlock hash {}; \
					nothing to recover", unlock_hash);
				return Ok(());
			},
			Err(err) => return Err(anyhow::Error::from(err)
				.context("error fetching round participation from server")),
		};

		if resp.input_vtxo_ids.is_empty() {
			error!("Participation {} must have at least a single input", unlock_hash);
			return Ok(());
		}
		if resp.output_vtxos.is_empty() {
			error!("Participation {} must have at least a single output", unlock_hash);
			return Ok(());
		}

		let mut output_vtxos = Vec::with_capacity(resp.output_vtxos.len());
		for raw in resp.output_vtxos.iter() {
			match <Vtxo<Full>>::deserialize(raw) {
				Ok(vtxo) => output_vtxos.push(vtxo),
				Err(e) => {
					error!("Not recovering round participation {}: \
						invalid output vtxo from server: {}", unlock_hash, e,
					);
					return Ok(());
				},
			}
		}

		// The participation was already completed by an earlier sync: the
		// state is removed once its outputs are in the wallet, so a replayed
		// completion message must not resurrect it.
		for vtxo in output_vtxos.iter() {
            if let Some(existing) = self.inner.db.get_wallet_vtxo(vtxo.id()).await? {
                if existing.state != (VtxoState::Locked {holder:None}) { return Ok(()); }
            }
		}

		info!("Recovering delegated round participation with unlock hash {}", unlock_hash);

		// The keys of the participation were derived by the wallet that
		// created it, so they may be past what this wallet has revealed.
		let output_pubkeys = output_vtxos.iter().filter_map(|v| v.user_pubkey()).collect::<Vec<_>>();
		self.find_vtxo_keypairs(output_pubkeys, self.inner.config.vtxo_key_gap_limit).await?;
		for vtxo in output_vtxos.iter() {
			let ours = match vtxo.user_pubkey() {
				Some(pubkey) => self.pubkey_keypair(&pubkey).await?.is_some(),
				None => false,
			};
			if !ours {
				error!("Not recovering round participation {}: \
					output vtxo {} is not ours", unlock_hash, vtxo.id(),
				);
				return Ok(());
			}
			if vtxo.server_pubkey() != ark_info.server_pubkey {
				error!("Not recovering round participation {}: output vtxo {} \
					commits to a foreign server pubkey {}",
					unlock_hash, vtxo.id(), vtxo.server_pubkey(),
				);
				return Ok(());
			}
		}

		let mut inputs = Vec::with_capacity(resp.input_vtxo_ids.len());
		let mut ids = HashSet::with_capacity(resp.input_vtxo_ids.len());
		for raw in resp.input_vtxo_ids {
			let id = match VtxoId::from_bytes(raw) {
				Ok(id) => id,
				Err(e) => {
					error!("Not recovering round participation {}: \
						invalid input vtxo id from server: {}", unlock_hash, e,
					);
					return Ok(());
				},
			};
			if !ids.insert(id) {
				error!("Not recovering round participation {}: duplicate input {}", unlock_hash, id);
				return Ok(());
			}
			if self.inner.db.get_wallet_vtxo(id).await?.is_none() {
				let vtxo = self.fetch_vtxo(id).await?;
				// The server holds the input already, so its reported spend
				// state says nothing useful here; the round state machine marks
				// it spent once the participation completes.
				self.import_vtxo(&vtxo, ImportVtxoArgs {
					skip_status_check: true,
					..Default::default()
				}).await.with_context(|| format!(
					"failed to import input vtxo {} of round participation {}", id, unlock_hash,
				))?;
			}
			inputs.push(self.get_full_vtxo(id).await?);
		}

		let outputs = output_vtxos.iter().map(|vtxo| VtxoRequest {
			amount: vtxo.amount(),
			policy: vtxo.policy().clone(),
		}).collect();

		let participation = RoundParticipation {
			inputs,
			outputs,
			unblinded_mailbox_id: Some(self.mailbox_identifier()),
		};

		// The participation is rebuilt from server data, so nothing else bounds
		// what the server claims we agreed to pay in fees.
		let (Some(total_in), Some(total_out)) =
			(participation.total_in(), participation.total_out())
		else {
			error!("Not recovering round participation {}: value overflow", unlock_hash);
			return Ok(());
		};
		let Some(fee) = total_in.checked_sub(total_out) else {
			error!("Not recovering round participation {}: its outputs of {} exceed \
				its inputs of {}", unlock_hash, total_out, total_in,
			);
			return Ok(());
		};
		let (Some(in_scaled), Some(fee_scaled)) = (
			total_in.checked_mul(MAX_RECOVERED_PARTICIPATION_FEE_PERCENT),
			fee.checked_mul(100),
		) else {
			error!("Not recovering round participation {}: value overflow", unlock_hash);
			return Ok(());
		};
		if fee_scaled > in_scaled {
			error!("Not recovering round participation {}: it pays {} in fees, \
				more than {}% of its {} input value",
				unlock_hash, fee, MAX_RECOVERED_PARTICIPATION_FEE_PERCENT, total_in,
			);
			return Ok(());
		}
		let scheduled_height = resp.scheduled_height.map(BlockHeight::new);
		let state = RoundState::new_delegated(participation, unlock_hash, scheduled_height, None);
		self.inner.db.store_round_state(&state).await?;
		Ok(())
	}

	/// Join an in-flight interactive round using a movement owned by the caller.
	/// Input locks remain attempt-scoped while the movement spans all rejected
	/// maintenance retries.
	pub(crate) async fn join_attempt_interactive_with_movement(
		&self,
		participation: RoundParticipation,
		attempt: &RoundAttempt,
		movement_id: MovementId,
	) -> anyhow::Result<StoredRoundState<Unlocked>> {
		self.inner.movements.patch_metadata(movement_id, &serde_json::json!({
			"refresh_submission_rejected": false,
		})).await?;
		let input_ids = participation.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
		self.lock_vtxos(&input_ids, Some(movement_id.into())).await
			.context("error locking input VTXOs")?;

		match self.join_attempt_interactive_inner(participation, attempt, Some(movement_id)).await {
			Ok(state) => Ok(state),
			Err(e) => {
				self.unlock_vtxos(&input_ids, Some(movement_id.into())).await
					.context("error unlocking input VTXOs")?;
				Err(e)
			},
		}
	}

	async fn join_attempt_interactive_inner(
		&self,
		participation: RoundParticipation,
		attempt: &RoundAttempt,
		movement_id: Option<MovementId>,
	) -> anyhow::Result<StoredRoundState<Unlocked>> {
		// Submit synchronously to the in-flight attempt. On rejection the
		// tonic::Status (carrying the unusable input ids in its `identifiers`
		// metadata) propagates up the error chain untouched.
		let attempt_state = start_attempt(self, &participation, attempt).await?;

		let mut state = RoundState::new_interactive(participation, movement_id);
		state.flow = RoundFlowState::InteractiveOngoing {
			round_seq: attempt.round_seq,
			attempt_seq: attempt.attempt_seq,
			state: attempt_state,
		};

		let id = self.inner.db.store_round_state(&state).await?;
		Ok(StoredRoundState::new(id, state))
	}

	/// Get all pending round states
	pub async fn pending_round_state_ids(&self) -> anyhow::Result<Vec<RoundStateId>> {
		self.inner.db.get_pending_round_state_ids().await
	}

	/// Get all pending round states
	pub async fn pending_round_states(&self) -> anyhow::Result<Vec<StoredRoundState<Unlocked>>> {
		let ids = self.inner.db.get_pending_round_state_ids().await?;
		let mut states = Vec::with_capacity(ids.len());
		for id in ids {
			if let Some(state) = self.inner.db.get_round_state_by_id(id).await? {
				states.push(state);
			}
		}
		Ok(states)
	}

	/// The amount the pending rounds will produce as new VTXOs, including
	/// participations still awaiting their round.
	///
	/// This is not the amount locked in rounds: an interactive participation
	/// locks its inputs once a round attempt starts and a delegated one once
	/// the server has issued the round. Use [Wallet::balance] for the amount
	/// locked.
	pub async fn pending_round_balance(&self) -> anyhow::Result<Amount> {
		let mut ret = Amount::ZERO;
		for round in self.pending_round_states().await? {
			ret += round.state().pending_balance();
		}
		Ok(ret)
	}

	/// Returns all VTXOs that are locked in a pending round
	///
	/// This excludes all input VTXOs for which the output VTXOs have already
	/// been created, and inputs the round does not hold: those of a delegated
	/// participation the server has not issued yet, which are still spendable
	/// or locked by another operation.
	pub async fn pending_round_input_vtxos(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		let mut ret = Vec::new();
		for round in self.pending_round_states().await? {
			let holder = round.state().lock_holder();
			let inputs = round.state().locked_pending_inputs();
			ret.reserve(inputs.len());
			for input in inputs {
				let v = self.get_vtxo_by_id(input.id()).await
					.context("unknown round input VTXO")?;
				if matches!(&v.state, VtxoState::Locked { holder: h } if *h == holder) {
					ret.push(v);
				}
			}
		}
		Ok(ret)
	}

	/// Sync each pending round that has no attempt in progress, and return the
	/// status of each round it synced.
	pub async fn sync_pending_rounds(&self) -> anyhow::Result<HashMap<RoundStateId, RoundStatus>> {
		let states = self.pending_round_states().await?;
		if states.is_empty() {
			return Ok(HashMap::new());
		}

		debug!("Syncing {} pending round states...", states.len());

		let ret = Arc::new(parking_lot::Mutex::new(HashMap::with_capacity(states.len())));
		let sync_one = |state: StoredRoundState<Unlocked>| {
			let ret = ret.clone();
			async move {
				// Round events drive an attempt; one only waiting for its
				// round is ours to sync.
				if state.state().ongoing_attempt() {
					return;
				}

				// drive_round_state holds that one's lock for the whole wait,
				// so skip it when contended rather than time out. The rest is
				// held briefly and worth waiting for.
				let locked = if state.state().ongoing_participation() {
					self.try_lock_round_state(state.id()).await
				} else {
					self.lock_wait_round_state(state.id()).await
				};
				let mut state = match locked {
					Ok(Some(state)) => state,
					Ok(None) => return,
					Err(e) => {
						warn!("Error locking round state: {:#}", e);
						return;
					},
				};

				let status = match state.sync(self).await {
					Ok(s) => s,
					Err(e) => {
						warn!("Error syncing round: {:#}", e);
						return;
					},
				};
				trace!("Synced round #{}, status: {:?}", state.id(), status);
				match status {
					RoundStatus::Confirmed { funding_txid } => {
						info!("Round confirmed. Funding tx {}", funding_txid);
						if let Err(e) = self.inner.db.remove_round_state(&state).await {
							warn!("Error removing confirmed round state from db: {:#}", e);
						}
					},
					RoundStatus::Unconfirmed { funding_txid } => {
						info!("Waiting for confirmations for round funding tx {}", funding_txid);
						if let Err(e) = self.inner.db.update_round_state(&state).await {
							warn!("Error updating pending round state in db: {:#}", e);
						}
					},
					RoundStatus::Pending => {
						if let Err(e) = self.inner.db.update_round_state(&state).await {
							warn!("Error updating pending round state in db: {:#}", e);
						}
					},
					RoundStatus::Failed { ref error } => {
						error!("Round failed: {}", error);
						if let Err(e) = self.inner.db.remove_round_state(&state).await {
							warn!("Error removing failed round state from db: {:#}", e);
						}
					},
					RoundStatus::Canceled => {
						error!("Round canceled");
						if let Err(e) = self.inner.db.remove_round_state(&state).await {
							warn!("Error removing canceled round state from db: {:#}", e);
						}
					},
				}
				ret.lock().insert(state.id(), status);
			}
		};
		// The other states go first: a pending delegated participation is
		// dropped only once a shared input is spent.
		let (delegated, others) = states.into_iter().partition::<Vec<_>, _>(|s| {
			matches!(s.state().flow, RoundFlowState::NonInteractivePending { .. })
		});
		tokio_stream::iter(others).for_each_concurrent(10, &sync_one).await;
		tokio_stream::iter(delegated).for_each_concurrent(10, &sync_one).await;

		Ok(Arc::into_inner(ret).expect("only ref left").into_inner())
	}

	/// Fetch last round event from server
	async fn get_last_round_event(&self) -> anyhow::Result<RoundEvent> {
		let (mut srv, _) = self.require_server().await?;
		let e = srv.client.last_round_event(protos::Empty {}).await?.into_inner();
		Ok(RoundEvent::try_from(e).context("invalid event format from server")?)
	}

	async fn inner_process_event(
		&self,
		state: &mut StoredRoundState,
		event: Option<&RoundEvent>,
	) {
		if let Some(event) = event && state.state().ongoing_participation() {
			let updated = state.state_mut().process_event(self, &event).await;
			if updated {
				if let Err(e) = self.inner.db.update_round_state(&state).await {
					error!("Error storing round state #{} after progress: {:#}", state.id(), e);
				}
			}
		}

		match state.sync(self).await {
			Err(e) => warn!("Error syncing round #{}: {:#}", state.id(), e),
			Ok(s) if s.is_final() => {
				info!("Round #{} finished with result: {:?}", state.id(), s);
				if let Err(e) = self.inner.db.remove_round_state(&state).await {
					warn!("Failed to remove finished round #{} from db: {:#}", state.id(), e);
				}
			},
			Ok(s) => {
				trace!("Round state #{} is now in state {:?}", state.id(), s);
				if let Err(e) = self.inner.db.update_round_state(&state).await {
					warn!("Error storing round state #{}: {:#}", state.id(), e);
				}
			},
		}
	}

	/// Try to make incremental progress on all pending round states
	///
	/// If the `last_round_event` argument is not provided, it will be fetched
	/// from the server.
	pub async fn progress_pending_rounds(
		&self,
		last_round_event: Option<&RoundEvent>,
	) -> anyhow::Result<()> {
		let states = self.pending_round_states().await?;
		if states.is_empty() {
			return Ok(());
		}

		info!("Processing {} rounds...", states.len());

		let mut last_round_event = last_round_event.map(|e| Cow::Borrowed(e));

		let has_ongoing_participation = states.iter()
			.any(|s| s.state().ongoing_participation());
		if has_ongoing_participation && last_round_event.is_none() {
			match self.get_last_round_event().await {
				Ok(e) => last_round_event = Some(Cow::Owned(e)),
				Err(e) => {
					warn!("Error fetching round event, \
						failed to progress ongoing rounds: {:#}", e);
				},
			}
		}

		let event = last_round_event.as_ref().map(|c| c.as_ref());

		let futs = states.into_iter().map(async |state| {
			let locked = self.lock_wait_round_state(state.id()).await?;
			if let Some(mut locked) = locked {
				self.inner_process_event(&mut locked, event).await;
			}
			Ok::<_, anyhow::Error>(())
		});

		futures::future::join_all(futs).await;

		Ok(())
	}

	pub async fn subscribe_round_events(&self)
		-> anyhow::Result<impl Stream<Item = anyhow::Result<RoundEvent>> + Unpin + use<>>
	{
		let (mut srv, _) = self.require_server().await?;
		let mut req = tonic::IntoRequest::into_request(protos::Empty {});
		req.set_timeout(SUBSCRIBE_REQUEST_TIMEOUT);
		let events = srv.client.subscribe_rounds(req).await?
			.into_inner().map(|m| {
				let m = m.context("received error on event stream")?;
				let e = RoundEvent::try_from(m.clone())
					.with_context(|| format!("error converting rpc round event: {:?}", m))?;
				trace!("Received round event: {}", e);
				Ok::<_, anyhow::Error>(e)
			});
		Ok(events)
	}

	/// A blocking call that will try to perform a full round participation
	/// for all ongoing rounds
	///
	/// Returns only once there is no ongoing rounds anymore.
	pub async fn participate_ongoing_rounds(&self) -> anyhow::Result<()> {
		let mut events = self.subscribe_round_events().await?;

		loop {
			// NB: we need to load all ongoing rounds on every iteration here
			// because some might be finished by another call
			let state_ids = self.pending_round_states().await?.iter()
				.filter(|s| s.state().ongoing_participation())
				.map(|s| s.id())
				.collect::<Vec<_>>();

			if state_ids.is_empty() {
				info!("All rounds handled");
				return Ok(());
			}

			let event = events.next().await
				.context("events stream broke")?
				.context("error on event stream")?;

			let futs = state_ids.into_iter().map(async |state| {
				let locked = self.lock_wait_round_state(state).await?;
				if let Some(mut locked) = locked {
					self.inner_process_event(&mut locked, Some(&event)).await;
				}
				Ok::<_, anyhow::Error>(())
			});

			futures::future::join_all(futs).await;
		}
	}

	/// Will cancel all pending rounds that can safely be canceled
	///
	/// All rounds that have not started yet can safely be canceled,
	/// as well as rounds where we have not yet signed any forfeit txs.
	pub async fn cancel_all_pending_rounds(&self) -> anyhow::Result<()> {
		// initial load to get all pending round states ids
		let state_ids = self.inner.db.get_pending_round_state_ids().await?;

		let futures = state_ids.into_iter().map(|state_id| {
			async move {
				// wait for lock and load again to ensure most recent state
				let mut state = match self.lock_wait_round_state(state_id).await {
					Ok(Some(s)) => s,
					Ok(None) => return,
					Err(e) => return warn!("Error loading round state #{}: {:#}", state_id, e),
				};

				if state.state().is_scheduled_waiting() { return; }
				match state.state_mut().try_cancel(self).await {
					Ok(true) => {
						if let Err(e) = self.inner.db.remove_round_state(&state).await {
							warn!("Error removing canceled round state from db: {:#}", e);
						}
					},
					Ok(false) => {},
					Err(e) => warn!("Error trying to cancel round #{}: {:#}", state_id, e),
				}
			}
		});

		join_all(futures).await;

		Ok(())
	}

	/// Try to cancel the given round
	pub async fn cancel_pending_round(&self, id: RoundStateId) -> anyhow::Result<()> {
		let mut state = self.lock_wait_round_state(id).await?
			.context("round state not found")?;

		if state.state_mut().try_cancel(self).await.context("failed to cancel round")? {
			self.inner.db.remove_round_state(&state).await
				.context("error removing canceled round state from db")?;
		} else {
			bail!("failed to cancel round");
		}

		Ok(())
	}

	/// Drive an already-joined round state to its final [RoundStatus], blocking
	/// on `events` and persisting each update.
	///
	/// Shared by [Wallet::refresh_vtxos] and the blocking maintenance
	/// refresh: the latter submits its participation up-front (against an
	/// in-flight attempt) and then drives the resulting round to completion
	/// here. The round state is kept until the round tx fully confirms.
	pub(crate) async fn drive_round_state<S>(
		&self,
		mut state: StoredRoundState,
		events: &mut S,
	) -> anyhow::Result<RoundStatus>
	where
		S: Stream<Item = anyhow::Result<RoundEvent>> + Unpin,
	{
		loop {
			if !state.state().ongoing_participation() {
				let status = state.sync(self).await?;
				match status {
					RoundStatus::Failed { error } => bail!("round failed: {}", error),
					RoundStatus::Canceled => bail!("round canceled"),
					status => return Ok(status),
				}
			}

			let event = events.next().await
				.context("events stream broke")?
				.context("error on event stream")?;
			if state.state_mut().process_event(self, &event).await {
				self.inner.db.update_round_state(&state).await?;
			}
		}
	}
}

#[cfg(test)]
mod test {
	use super::*;

	use bitcoin::secp256k1::Secp256k1;

	use ark::VtxoPolicy;
	use ark::arkoor::ArkoorPackageBuilder;
	use ark::tree::signed::{HashlockVersion, UnlockPreimage, VtxoLeafSpec};

	fn pubkey() -> bitcoin::secp256k1::PublicKey {
		let secp = Secp256k1::new();
		Keypair::new(&secp, &mut rand::thread_rng()).public_key()
	}

	fn nonces() -> Vec<Vec<SecretNonce>> {
		let secp = Secp256k1::new();
		let key = Keypair::new(&secp, &mut rand::thread_rng());
		// Shape mirrors what start_attempt produces: outer Vec is one
		// entry per cosign keypair, inner Vec is the tree-depth set of
		// pre-generated nonces.
		vec![vec![musig::nonce_pair(&key).0, musig::nonce_pair(&key).0]]
	}

	#[test]
	fn accepts_hash_locked_leaves_of_both_versions() {
		let secp = Secp256k1::new();
		let mut rng = rand::thread_rng();
		let user_key = Keypair::new(&secp, &mut rng);
		let user_cosign_key = Keypair::new(&secp, &mut rng);
		let server_key = Keypair::new(&secp, &mut rng);
		let server_cosign_key = Keypair::new(&secp, &mut rng);

		let preimage: UnlockPreimage = rand::random();
		let unlock_hash = UnlockHash::hash(&preimage);

		let outputs = (0..2u64).map(|i| VtxoRequest {
			amount: Amount::from_sat(10_000 + i),
			policy: VtxoPolicy::new_pubkey(user_key.public_key()),
		}).collect::<Vec<_>>();

		// Delegated participations from rounds that predate the v1 hashlock
		// clauses have leaves with the v0 policy and genesis transition, so
		// the check must accept the still-locked leaves of both versions.
		for version in [HashlockVersion::V0, HashlockVersion::V1] {
			let (tree, funding_tx) = ark::test_util::build_signed_tree(
				version, outputs.iter().cloned(),
				&user_cosign_key, &server_key, &server_cosign_key, unlock_hash,
			);
			for vtxo in tree.into_cached_tree().output_vtxos() {
				check_vtxo_fails_hash_lock(&funding_tx, &vtxo, unlock_hash).unwrap_or_else(|e| panic!(
					"locked {:?} leaf vtxo should be accepted: {:#}", version, e,
				));
			}
		}
	}

	#[test]
	fn rejects_locked_round_vtxo_with_tampered_point() {
		let secp = Secp256k1::new();
		let mut rng = rand::thread_rng();
		let user_key = Keypair::new(&secp, &mut rng);
		let user_cosign_key = Keypair::new(&secp, &mut rng);
		let server_key = Keypair::new(&secp, &mut rng);
		let server_cosign_key = Keypair::new(&secp, &mut rng);
		let preimage: UnlockPreimage = rand::random();
		let unlock_hash = UnlockHash::hash(&preimage);
		let outputs = (0..2u64).map(|i| VtxoRequest {
			amount: Amount::from_sat(10_000 + i),
			policy: VtxoPolicy::new_pubkey(user_key.public_key()),
		}).collect::<Vec<_>>();

		let (tree, funding_tx) = ark::test_util::build_signed_tree(
			HashlockVersion::V1, outputs,
			&user_cosign_key, &server_key, &server_cosign_key, unlock_hash,
		);
		let vtxo = tree.into_cached_tree().output_vtxos().next().unwrap();

		// Bump the point's vout (last 4 bytes of the encoding) without touching
		// the genesis, so the leaf still validates up to the terminal transition.
		let mut encoded = vtxo.serialize();
		let vout_offset = encoded.len() - 4;
		encoded[vout_offset] = 1;
		let tampered = Vtxo::<Full>::deserialize(&encoded).unwrap();

		assert!(tampered.validate_unsigned(&funding_tx).is_err());
		assert!(check_vtxo_fails_hash_lock(&funding_tx, &tampered, unlock_hash).is_err(),
			"tampered point must be rejected before forfeits are sent");
	}

	#[test]
	fn rejects_vtxo_that_fails_a_hash_lock_before_the_last_transition() {
		let secp = Secp256k1::new();
		let mut rng = rand::thread_rng();
		let user_key = Keypair::new(&secp, &mut rng);
		let user_cosign_key = Keypair::new(&secp, &mut rng);
		let server_key = Keypair::new(&secp, &mut rng);
		let server_cosign_key = Keypair::new(&secp, &mut rng);
		let preimage: UnlockPreimage = rand::random();
		let unlock_hash = UnlockHash::hash(&preimage);
		let outputs = (0..2u64).map(|i| VtxoRequest {
			amount: Amount::from_sat(10_000 + i),
			policy: VtxoPolicy::new_pubkey(user_key.public_key()),
		}).collect::<Vec<_>>();

		let (tree, funding_tx) = ark::test_util::build_signed_tree(
			HashlockVersion::V1, outputs,
			&user_cosign_key, &server_key, &server_cosign_key, unlock_hash,
		);
		let locked = tree.into_cached_tree().output_vtxos().next().unwrap();

		// An arkoor spend of the still-locked leaf puts the hash-locked
		// transition before the arkoor transition.
		let builder = ArkoorPackageBuilder::new_claim_all(
			[locked], VtxoPolicy::new_pubkey(user_key.public_key()),
		).unwrap().generate_user_nonces(&[user_key]).unwrap();
		let cosign = ArkoorPackageBuilder::from_cosign_request(builder.cosign_request()).unwrap()
			.server_cosign(&server_key).unwrap()
			.cosign_response();
		let [vtxo] = builder.user_cosign(&[user_key], cosign).unwrap()
			.build_signed_vtxos().try_into().unwrap();

		vtxo.validate_unsigned(&funding_tx).expect("the vtxo is valid without signatures");
		match vtxo.validate(&funding_tx) {
			Err(VtxoValidationError::GenesisTransition {
				genesis_idx: 1, genesis_len: 4, transition_kind, ..
			}) if transition_kind == TransitionKind::HashLockedCosigned.as_str() => {},
			other => panic!("the hash lock must fail before the last transition: {:?}", other),
		}
		assert!(check_vtxo_fails_hash_lock(&funding_tx, &vtxo, unlock_hash).is_err(),
			"a vtxo that fails a hash lock before its last transition must be rejected");
	}

	#[test]
	fn rejects_round_vtxo_locked_by_another_unlock_hash() {
		let secp = Secp256k1::new();
		let mut rng = rand::thread_rng();
		let user_key = Keypair::new(&secp, &mut rng);
		let user_cosign_key = Keypair::new(&secp, &mut rng);
		let server_key = Keypair::new(&secp, &mut rng);
		let server_cosign_key = Keypair::new(&secp, &mut rng);

		let our_unlock_hash = UnlockHash::hash(&rand::random::<UnlockPreimage>());
		let other_unlock_hash = UnlockHash::hash(&rand::random::<UnlockPreimage>());

		let outputs = (0..2u64).map(|i| VtxoRequest {
			amount: Amount::from_sat(10_000 + i),
			policy: VtxoPolicy::new_pubkey(user_key.public_key()),
		}).collect::<Vec<_>>();

		for version in [HashlockVersion::V0, HashlockVersion::V1] {
			let (tree, funding_tx) = ark::test_util::build_signed_tree(
				version, outputs.iter().cloned(),
				&user_cosign_key, &server_key, &server_cosign_key, other_unlock_hash,
			);
			for vtxo in tree.into_cached_tree().output_vtxos() {
				// The leaf is otherwise valid, so only the unlock hash rejects it.
				check_vtxo_fails_hash_lock(&funding_tx, &vtxo, other_unlock_hash)
					.unwrap_or_else(|e| panic!("{:?} leaf vtxo should be accepted: {:#}", version, e));
				assert!(check_vtxo_fails_hash_lock(&funding_tx, &vtxo, our_unlock_hash).is_err(),
					"{:?} leaf vtxo locked by another unlock hash must be rejected", version);
			}
		}
	}

	#[tokio::test]
	async fn new_vtxos_skip_leaves_locked_by_another_unlock_hash() {
		let secp = Secp256k1::new();
		let mut rng = rand::thread_rng();
		let user_key = Keypair::new(&secp, &mut rng);
		let user_cosign_key = Keypair::new(&secp, &mut rng);
		let server_key = Keypair::new(&secp, &mut rng);
		let server_cosign_key = Keypair::new(&secp, &mut rng);

		let our_unlock_hash = UnlockHash::hash(&rand::random::<UnlockPreimage>());
		let other_unlock_hash = UnlockHash::hash(&rand::random::<UnlockPreimage>());

		let output = VtxoRequest {
			amount: Amount::from_sat(10_000),
			policy: VtxoPolicy::new_pubkey(user_key.public_key()),
		};
		let participation = RoundParticipation {
			inputs: vec![],
			outputs: vec![output.clone()],
			unblinded_mailbox_id: None,
		};

		// The leaf locked by the other hash comes first and matches our output
		// on policy and amount.
		let leaves = [other_unlock_hash, our_unlock_hash].map(|unlock_hash| VtxoLeafSpec {
			vtxo: output.clone(),
			cosign_pubkey: None,
			unlock_hash: unlock_hash,
		});
		let (tree, funding_tx) = ark::test_util::build_signed_tree_with_leaves(
			HashlockVersion::V1, leaves, &user_cosign_key, &server_key, &server_cosign_key,
		);

		let new_vtxos = construct_new_vtxos(
			&participation, &funding_tx, &tree.spec, &tree.cosign_sigs, our_unlock_hash,
		).await.expect("our leaf is in the tree");
		assert_eq!(new_vtxos.len(), 1);
		assert_eq!(new_vtxos[0].unlock_hash(), Some(our_unlock_hash));
	}

	#[test]
	fn refuses_vtxos_without_room_for_unilateral_exit() {
		let secp = Secp256k1::new();
		let mut rng = rand::thread_rng();
		let user_key = Keypair::new(&secp, &mut rng);
		let user_cosign_key = Keypair::new(&secp, &mut rng);
		let server_key = Keypair::new(&secp, &mut rng);
		let server_cosign_key = Keypair::new(&secp, &mut rng);

		let preimage: UnlockPreimage = rand::random();
		let unlock_hash = UnlockHash::hash(&preimage);

		let outputs = (0..2u64).map(|i| VtxoRequest {
			amount: Amount::from_sat(10_000 + i),
			policy: VtxoPolicy::new_pubkey(user_key.public_key()),
		}).collect::<Vec<_>>();

		let (tree, _funding_tx) = ark::test_util::build_signed_tree(
			HashlockVersion::V1, outputs,
			&user_cosign_key, &server_key, &server_cosign_key, unlock_hash,
		);
		let vtxos = tree.into_cached_tree().output_vtxos().collect::<Vec<_>>();

		// The tree expires at height 101_000, so with an exit margin of 12
		// (counted twice, for the old and the new exit) plus the input exit
		// delta of 6, the last acceptable tip is 100_970.
		check_output_vtxos_exitable(&vtxos, BlockHeight::new(100_970), BlockDelta::new(12), BlockDelta::new(6))
			.expect("vtxos with room for a unilateral exit should be accepted");
		assert!(check_output_vtxos_exitable(&vtxos, BlockHeight::new(100_971), BlockDelta::new(12), BlockDelta::new(6)).is_err(),
			"vtxos without room for a unilateral exit must be rejected");
	}

	#[test]
	fn round_vtxos_must_match_the_participation() {
		let secp = Secp256k1::new();
		let mut rng = rand::thread_rng();
		let user_key = Keypair::new(&secp, &mut rng);
		let user_cosign_key = Keypair::new(&secp, &mut rng);
		let server_key = Keypair::new(&secp, &mut rng);
		let server_cosign_key = Keypair::new(&secp, &mut rng);
		let preimage: UnlockPreimage = rand::random();
		let unlock_hash = UnlockHash::hash(&preimage);

		// Two identical requests, so only the duplicate check can tell a
		// duplicate VTXO apart.
		let outputs = vec![VtxoRequest {
			amount: Amount::from_sat(10_000),
			policy: VtxoPolicy::new_pubkey(user_key.public_key()),
		}; 2];
		let (tree, funding_tx) = ark::test_util::build_signed_tree(
			HashlockVersion::V1, outputs.iter().cloned(),
			&user_cosign_key, &server_key, &server_cosign_key, unlock_hash,
		);
		let vtxos = tree.into_cached_tree().output_vtxos().collect::<Vec<_>>();
		let part = RoundParticipation {
			inputs: vec![ark::test_util::VTXO_VECTORS.board_vtxo.clone()],
			outputs,
			unblinded_mailbox_id: None,
		};
		#[allow(deprecated)]
		let ark_info = ArkInfo {
			network: bitcoin::Network::Regtest,
			server_pubkey: server_key.public_key(),
			mailbox_pubkey: server_key.public_key(),
			round_interval: Duration::from_secs(60),
			nb_round_nonces: 8,
			vtxo_exit_delta: BlockDelta::new(24),
			vtxo_lifetime: BlockDelta::new(1000),
			htlc_send_expiry_delta: BlockDelta::new(100),
			htlc_expiry_delta: BlockDelta::new(100),
			max_vtxo_amount: None,
			required_board_confirmations: 1,
			max_user_invoice_cltv_delta: BlockDelta::new(100),
			min_board_amount: Amount::from_sat(1000),
			max_board_amount: None,
			vtxo_expiry_delta: BlockDelta::new(1000),
			offboard_feerate: bitcoin::FeeRate::ZERO,
			max_offboard_inputs: 1,
			max_round_participation_outputs: 4,
			max_round_participation_inputs: None,
			max_round_amount: None,
			ln_receive_anti_dos_required: false,
			fees: Default::default(),
			max_vtxo_exit_depth: 10,
			tos_link: None,
		};

		// The tree expires at height 101_000. With an exit margin of 12
		// (counted twice) plus the input exit delta of 2016, the last
		// acceptable tip is 98_960.
		let check = |
			part: &RoundParticipation,
			vtxos: &[Vtxo<Full>],
			ark_info: &ArkInfo,
			scheduled_height: Option<BlockHeight>,
			tip: u32,
		| check_round_matches_participation(
			part, unlock_hash, vtxos, &funding_tx, ark_info, scheduled_height,
			BlockHeight::new(tip), BlockDelta::new(12),
		);

		check(&part, &vtxos, &ark_info, None, 98_960).expect("the round matches");

		check(&part, &vtxos[..1], &ark_info, None, 98_960).expect_err("a missing vtxo");

		let duplicate = [vtxos[0].clone(), vtxos[0].clone()];
		check(&part, &duplicate, &ark_info, None, 98_960).expect_err("a duplicate vtxo");

		let mut other_amount = part.clone();
		other_amount.outputs[0].amount = Amount::from_sat(10_001);
		check(&other_amount, &vtxos, &ark_info, None, 98_960).expect_err("another amount");

		let other_server = ArkInfo { server_pubkey: user_key.public_key(), ..ark_info.clone() };
		check(&part, &vtxos, &other_server, None, 98_960).expect_err("another server pubkey");

		check(&part, &vtxos, &ark_info, None, 98_961).expect_err("no room for an exit");
		check(&part, &vtxos, &ark_info, Some(BlockHeight::new(101_000)), 98_960)
			.expect_err("the tree expires at the scheduled height");
	}

	#[test]
	fn stash_and_take() {
		let store = RoundSecretNonces::new();
		let k = pubkey();
		store.stash(k, nonces());

		assert!(store.take(&k).is_some());
	}

	#[test]
	fn cannot_take_twice() {
		let store = RoundSecretNonces::new();
		let k = pubkey();
		store.stash(k, nonces());

		assert!(store.take(&k).is_some());
		assert!(store.take(&k).is_none());
	}

	#[test]
	fn cannot_take_after_forget() {
		let store = RoundSecretNonces::new();
		let k = pubkey();
		store.stash(k, nonces());
		store.forget(&k);

		assert!(store.take(&k).is_none());
	}

	#[test]
	fn stash_overrides_stash() {
		let secp = Secp256k1::new();
		let key = Keypair::new(&secp, &mut rand::thread_rng());
		let nonces_1 = vec![vec![musig::nonce_pair(&key).0]];
		let nonces_2 = vec![];

		let store = RoundSecretNonces::new();
		store.stash(key.public_key(), nonces_1);
		store.stash(key.public_key(), nonces_2);

		let taken = store.take(&key.public_key()).expect("nonces present");
		assert_eq!(taken.len(), 0);
	}
}

#[cfg(all(test, feature = "sqlite"))]
mod hark_lifecycle_tests {
	use super::*;
	use crate::persist::{BarkPersister, sqlite::SqliteClient};
	use crate::lock_manager::{LockManager, memory::MemoryLockManager};
	const KEY: &str = "pw:disposable-hark-checkpoint";
	fn state() -> RoundState {
		RoundState { scheduled_waiting: false, done: false, participation: RoundParticipation { inputs: vec![], outputs: vec![], unblinded_mailbox_id: None }, flow: RoundFlowState::InteractivePending, new_vtxos: vec![], sent_forfeit_sigs: false, movement_id: None }
	}
	#[tokio::test]
	async fn scheduled_waiting_checkpoint_reopens_and_legacy_stays_reserved() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("scheduled.sqlite");
		let mut waiting = state();
		waiting.movement_id = Some(MovementId(1));
		waiting.participation.inputs = vec![ark::test_util::VTXO_VECTORS.board_vtxo.clone()];
		waiting.flow = RoundFlowState::NonInteractivePending {
			unlock_hash: UnlockHash::hash(&[42; 32]), scheduled_height: Some(100.into()),
		};
		assert!(!waiting.is_scheduled_waiting(), "a target height is not acceptance proof");
		waiting.scheduled_waiting = true;
		assert!(waiting.is_scheduled_waiting());
		let db = SqliteClient::open_with_key(&path, KEY).unwrap();
		let id = db.store_round_state(&waiting).await.unwrap();
		drop(db);
		let db = SqliteClient::open_with_key(&path, KEY).unwrap();
		let stored = db.get_round_state_by_id(id).await.unwrap().unwrap();
		assert!(stored.state().is_scheduled_waiting());
		let mut encoded = serde_json::to_value(crate::persist::models::SerdeRoundState::from(&waiting)).unwrap();
		encoded.as_object_mut().unwrap().remove("scheduled_waiting");
		let legacy: crate::persist::models::SerdeRoundState = serde_json::from_value(encoded).unwrap();
		assert!(!RoundState::from(legacy).is_scheduled_waiting());
		// Existing SQLCipher blobs use MessagePack positional arrays, not JSON
		// objects. Removing the appended seventh field recreates that format.
		let mut old_blob = rmp_serde::to_vec(&crate::persist::models::SerdeRoundState::from(&waiting)).unwrap();
		assert_eq!(old_blob[0], 0x97);
		assert_eq!(old_blob.pop(), Some(0xc3));
		old_blob[0] = 0x96;
		let legacy: crate::persist::models::SerdeRoundState = rmp_serde::from_slice(&old_blob).unwrap();
		assert!(!RoundState::from(legacy).is_scheduled_waiting());
		waiting.sent_forfeit_sigs = true;
		assert!(!waiting.is_scheduled_waiting(), "forfeit evidence always revokes waiting permission");
	}
	#[tokio::test]
	async fn hark_lifecycle_stop_before_rpc_poll_does_not_claim_sent() {
		let stop = tokio_util::sync::CancellationToken::new(); stop.cancel();
		let result = wait_hark_forfeit_response(&stop, async { panic!("RPC must not start"); #[allow(unreachable_code)] Ok::<(), anyhow::Error>(()) }).await;
		assert!(matches!(result, Err(HarkForfeitError::Err(_))));
	}
	#[tokio::test]
	async fn hark_lifecycle_accepted_response_held_persists_original_round_and_new_resource_works() {
		let dir = tempfile::tempdir().unwrap(); let path = dir.path().join("rounds.sqlite");
		let db = SqliteClient::open_with_key(&path, KEY).unwrap();
		let id = db.store_round_state(&state()).await.unwrap();
		let locks = MemoryLockManager::new();
		let mut stored = db.get_round_state_by_id(id).await.unwrap().unwrap().lock(locks.try_lock("hark-round").await.unwrap().unwrap());
		let resource = Arc::new(crate::hark_lifecycle::HarkLifecycle::default());
		let lease = resource.begin().unwrap(); let token = resource.token();
		let (accepted, received) = tokio::sync::oneshot::channel();
		let output = ark::test_util::VTXO_VECTORS.round1_vtxo.clone();
		assert!(output.has_unlock_signature());
		stored.state_mut().new_vtxos = vec![output];
		stored.state_mut().sent_forfeit_sigs = true;
		store_hark_forfeit_checkpoint(&db, &stored, &resource).await.unwrap();
		let probe_path = path.clone();
		let rpc = tokio::spawn(async move {
			wait_hark_forfeit_response(&token, async {
				let probe = SqliteClient::open_with_key(&probe_path, KEY).unwrap();
				let checkpoint = probe.get_round_state_by_id(id).await.unwrap().unwrap();
				assert!(checkpoint.state().sent_forfeit_sigs);
				assert!(checkpoint.state().new_vtxos[0].has_unlock_signature());
				accepted.send(()).unwrap();
				std::future::pending::<Result<(), anyhow::Error>>().await
			}).await
		});
		received.await.unwrap(); resource.stop();
		assert!(resource.close_result().is_err());
		assert!(matches!(rpc.await.unwrap(), Err(HarkForfeitError::SentForfeits(_))));
		stored.state_mut().done = true; // A partial completion still stays in memory.
		drop(lease); resource.close_result().unwrap();
		let old = resource.token(); assert!(old.is_cancelled()); assert!(resource.begin().is_err());
		drop(stored); drop(db);
		let reopened = SqliteClient::open_with_key(&path, KEY).unwrap();
		let recovered = reopened.get_round_state_by_id(id).await.unwrap().unwrap();
		assert!(recovered.state().sent_forfeit_sigs); assert!(!recovered.state().done);
		assert!(recovered.state().new_vtxos[0].has_unlock_signature());
		assert_eq!(reopened.get_pending_round_state_ids().await.unwrap(), vec![id]);
		let fresh = Arc::new(crate::hark_lifecycle::HarkLifecycle::default());
		let _lease = fresh.begin().unwrap();
		wait_hark_forfeit_response(&fresh.token(), async { Ok::<_, anyhow::Error>(()) }).await.unwrap();
		assert!(old.is_cancelled());
	}
	#[tokio::test]
	async fn hark_lifecycle_daemon_read_stop_drops_actual_sqlite_owner() {
		let dir = tempfile::tempdir().unwrap(); let path = dir.path().join("read-owner.sqlite");
		let _db = SqliteClient::open_with_key(&path, KEY).unwrap();
		let connection = rusqlite::Connection::open(&path).unwrap();
		connection.pragma_update(None, "key", "disposable-hark-checkpoint").unwrap();
		connection.execute_batch("BEGIN IMMEDIATE").unwrap();
		let stop = tokio_util::sync::CancellationToken::new(); let signal = stop.clone();
		let (entered, held) = tokio::sync::oneshot::channel();
		let read = tokio::spawn(async move {
			crate::daemon::read_until_shutdown(&signal, async move {
				let _owner = connection;
				entered.send(()).unwrap();
				std::future::pending::<anyhow::Result<()>>().await
			}).await
		});
		held.await.unwrap();
		let probe = rusqlite::Connection::open(&path).unwrap();
		probe.pragma_update(None, "key", "disposable-hark-checkpoint").unwrap();
		probe.busy_timeout(Duration::ZERO).unwrap();
		assert!(probe.execute_batch("BEGIN IMMEDIATE").is_err());
		stop.cancel(); assert!(read.await.unwrap().unwrap().is_none());
		probe.execute_batch("BEGIN IMMEDIATE; ROLLBACK").unwrap();
	}

	#[tokio::test]
	async fn hark_lifecycle_persistence_failure_prevents_clean_close() {
		let dir = tempfile::tempdir().unwrap(); let path = dir.path().join("rounds.sqlite");
		let db = SqliteClient::open_with_key(&path, KEY).unwrap(); let id = db.store_round_state(&state()).await.unwrap();
		let locks = MemoryLockManager::new();
		let mut stored = db.get_round_state_by_id(id).await.unwrap().unwrap().lock(locks.try_lock("hark-failure").await.unwrap().unwrap());
		stored.state_mut().sent_forfeit_sigs = true;
		// Replace only the disposable fixture path with a directory: every persistence write fails.
		std::fs::remove_file(&path).unwrap(); std::fs::create_dir(&path).unwrap();
		let resource = crate::hark_lifecycle::HarkLifecycle::default();
		assert!(store_hark_forfeit_checkpoint(&db, &stored, &resource).await.is_err());
		assert!(resource.close_result().is_err());
	}
}
