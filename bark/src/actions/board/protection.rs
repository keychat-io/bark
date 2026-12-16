//! The fixed maintenance lane for a confirmed board awaiting Ark registration.

use std::{collections::HashSet, time::Duration};

use anyhow::Context;
use bitcoin::{OutPoint, Transaction, Txid};

use ark::Vtxo;
use ark::vtxo::{Bare, Full};
use bitcoin_ext::{BlockDelta, BlockHeight, BlockRef, TxStatus};
use server_rpc::client::ConnectError;
#[cfg(feature = "native")]
use server_rpc::client::CreateEndpointError;
use tonic::Code;

use crate::actions::{WalletActionCheckpoint, WalletActionId};
use crate::actions::board as v2;
use crate::chain::ChainSource;
use crate::daemon::tip_watcher::TipSource;
use crate::exit::ExitStateKind;
use crate::movement::{MovementId, MovementStatus, update::MovementUpdate};
use crate::persist::models::StoredBoard;
use crate::subsystem::{BoardMovement, Subsystem};
use crate::vtxo::{VtxoLockHolder, VtxoState};
use crate::{Config, ServerIdentityMismatch, ServerMailboxIdentityMismatch, UnsafeArkInfo, Wallet, WalletVtxo};

use super::{
	BoardLegacy, BoardRecovery, BoardRegistrationFailure, Progress, board_action_id, confirmations,
	register_rpc,
};

/// Leave time for persistence and the fresh economic/funding checks in the
/// embedding wallet even if the Ark RPC never returns.
const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(8);
const BOARD_EVIDENCE_TIMEOUT: Duration = Duration::from_secs(30);
const EARLY_REGISTRATION_ATTEMPTS: u64 = 2;

/// Result of the confirmed-board maintenance pass.
#[derive(Debug)]
pub enum BoardExitAssessment {
	/// The board is still waiting for local admission or has registered.
	Waiting,
	/// The exact exit path is available and an early cooperative retry remains.
	RetryingRegistration,
	/// The independent chain check could not establish an unspent exit path.
	PathUnavailable,
	/// Proceed to fee and funding review, or resume a previously selected exit.
	Ready(Box<BoardExitCandidate>),
}

/// The board must still belong to the reviewed action when an exit is started.
/// A stale receipt from an earlier maintenance pass cannot authorize an exit.
#[derive(Debug)]
pub struct BoardExitCandidate {
	pub vtxo: WalletVtxo,
	pub registration_failure: BoardRegistrationFailure,
	pub exit_selected: bool,
	pub threshold_height: BlockHeight,
	funding: OutPoint,
	confirmed_at: BlockRef,
	recovery: BoardRecovery,
}

/// Conditions saved at opening or derived from the board's own VTXO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardExitTerms {
	pub threshold_height: BlockHeight,
	pub required_confirmations: u32,
}

struct BoardCheckpoint {
	action: WalletActionCheckpoint,
	stored: Option<StoredBoard>,
	movement_id: MovementId,
	vtxo_id: ark::VtxoId,
	amount: bitcoin::Amount,
	required: u32,
	confirming: bool,
	recovery: BoardRecovery,
	holder: VtxoLockHolder,
}

impl BoardCheckpoint {
	async fn set_recovery(&mut self, wallet: &Wallet, recovery: BoardRecovery) -> anyhow::Result<()> {
		match &mut self.action {
			WalletActionCheckpoint::BoardLegacy(board) => board.recovery = recovery,
			WalletActionCheckpoint::Board(board) => board.recovery = recovery,
			_ => unreachable!("only board checkpoints are returned by protected_board"),
		}
		let id = self.action.id();
		wallet.inner.db.upsert_wallet_action_checkpoint(&id, &self.action).await?;
		self.recovery = recovery;
		Ok(())
	}

	fn signed_funding(&self) -> anyhow::Result<Option<Transaction>> {
		match &self.action {
			WalletActionCheckpoint::BoardLegacy(board) => board.to_broadcast(),
			WalletActionCheckpoint::Board(_) => v2::to_broadcast(self.stored.as_ref().context("missing stored board")?),
			_ => unreachable!("only board checkpoints are returned by protected_board"),
		}
	}
}

struct ConfirmedBoard {
	board: BoardCheckpoint,
	vtxo: WalletVtxo,
	proof: Vtxo<Full>,
	confirmed_at: BlockRef,
	tip_height: BlockHeight,
	threshold_height: BlockHeight,
}

impl ConfirmedBoard {
	fn candidate(self, failure: BoardRegistrationFailure, exit_selected: bool) -> BoardExitCandidate {
		BoardExitCandidate {
			funding: self.proof.chain_anchor(),
			vtxo: self.vtxo,
			registration_failure: failure,
			exit_selected,
			threshold_height: self.threshold_height,
			confirmed_at: self.confirmed_at,
			recovery: self.board.recovery,
		}
	}
}

pub(super) fn within_exit_window(
	config: &Config,
	vtxo: &Vtxo<Bare>,
	tip: BlockHeight,
	externally_managed: bool,
) -> bool {
	tip >= exit_threshold(config, vtxo) && (externally_managed || tip < vtxo.expiry_height())
}

fn exit_threshold(config: &Config, vtxo: &Vtxo<Bare>) -> BlockHeight {
	let expiry: u32 = vtxo.expiry_height().into();
	BlockHeight::new(expiry.saturating_sub(exit_window(config, vtxo.exit_delta())))
}

fn exit_window(config: &Config, exit_delta: BlockDelta) -> u32 {
	config
		.vtxo_refresh_expiry_threshold
		.to_u32()
		.max(exit_safety_blocks(config, exit_delta))
}

fn exit_safety_blocks(config: &Config, exit_delta: BlockDelta) -> u32 {
	exit_delta.to_u32() + config.vtxo_exit_margin.to_u32()
}

fn registration_retry_deadline(
	config: &Config,
	vtxo: &Vtxo<Bare>,
	attempt: u64,
	failure: BoardRegistrationFailure,
) -> Option<BlockHeight> {
	(failure == BoardRegistrationFailure::RegistrationUnconfirmed && attempt < EARLY_REGISTRATION_ATTEMPTS)
		.then(|| {
			let expiry = vtxo.expiry_height().to_u32();
			BlockHeight::new(expiry.saturating_sub(exit_safety_blocks(config, vtxo.exit_delta())))
		})
}

impl Wallet {
	async fn protected_board(&self, id: &WalletActionId) -> anyhow::Result<Option<BoardCheckpoint>> {
		let Some(action) = self.inner.db.get_wallet_action_checkpoint(id).await? else {
			return Ok(None);
		};
		ensure!(action.id() == *id, "board checkpoint does not match the funding");
		let board = match &action {
			WalletActionCheckpoint::BoardLegacy(board) => {
				let Some(required) = board.required_confirmations else { return Ok(None) };
				BoardCheckpoint {
					action: action.clone(),
					stored: None,
					movement_id: board.movement_id,
					vtxo_id: board.vtxo_id,
					amount: board.amount,
					required,
					confirming: matches!(board.progress, Progress::Confirming { .. }),
					recovery: board.recovery,
					holder: board.movement_id.into(),
				}
			}
			WalletActionCheckpoint::Board(board) => {
				let stored = self.inner.db.get_board(id).await?.context("board missing from board table")?;
				let Some(required) = stored.required_confirmations else { return Ok(None) };
				BoardCheckpoint {
					action: action.clone(),
					movement_id: stored.movement_id,
					vtxo_id: board.vtxo_id,
					amount: stored.vtxo_amount,
					stored: Some(stored),
					required,
					confirming: matches!(board.progress, v2::Progress::Registering { .. }),
					recovery: board.recovery,
					holder: VtxoLockHolder::Action { id: id.clone() },
				}
			}
			_ => return Ok(None),
		};
		Ok(Some(board))
	}

	/// Board VTXOs whose chosen exit still owns fee funding, including an
	/// interrupted handoff which has a decision but no exit row yet.
	pub async fn committed_board_exit_ids(&self) -> anyhow::Result<Vec<ark::VtxoId>> {
		let mut ids = self
			.legacy_boards_in_progress()
			.await?
			.into_iter()
			.filter(|board| matches!(board.recovery, BoardRecovery::ExitSelected { .. }))
			.map(|board| board.vtxo_id)
			.collect::<Vec<_>>();
		ids.extend(self.boards_in_progress().await?.into_iter()
			.filter(|board| matches!(board.recovery, BoardRecovery::ExitSelected { .. }))
			.map(|board| board.vtxo_id));
		let finished = self
			.inner
			.db
			.get_exit_vtxo_entries_by_ids(&ids)
			.await?
			.into_iter()
			.filter(|exit| ExitStateKind::FINISHED_STATES.contains(&exit.state.kind()))
			.map(|exit| exit.vtxo_id)
			.collect::<HashSet<_>>();
		ids.retain(|id| !finished.contains(id));
		Ok(ids)
	}

	/// Local projection of the original board's expiry and funding gates.
	/// Legacy boards without trustworthy opening terms have no exit terms.
	pub async fn board_exit_terms(&self, funding: OutPoint) -> anyhow::Result<Option<BoardExitTerms>> {
		let id = board_action_id(funding);
		let Some(board) = self.protected_board(&id).await? else { return Ok(None) };
		let vtxo = match &board.action {
			WalletActionCheckpoint::BoardLegacy(BoardLegacy { progress: Progress::Broadcasting { signed_vtxo }, .. }) => signed_vtxo.to_bare(),
			WalletActionCheckpoint::Board(_) if !board.confirming => {
				let stored = board.stored.as_ref().context("missing stored board")?;
				stored.params().check()?.build_vtxo(stored.exit_sig)?.to_bare()
			}
			_ => self.get_vtxo_by_id(board.vtxo_id).await?.vtxo,
		};
		ensure!(vtxo.chain_anchor() == funding && vtxo.id() == board.vtxo_id,
			"board threshold does not match the original funding and VTXO");

		Ok(Some(BoardExitTerms {
			threshold_height: exit_threshold(self.config(), &vtxo),
			required_confirmations: board.required.max(1),
		}))
	}

	/// Fixed maintenance only. Recheck the exact funded board and try bounded
	/// cooperative registration before considering its unilateral exit. Existing
	/// exit decisions are resumed without another registration attempt.
	pub async fn retry_board_registration_for_exit(
		&self,
		funding: OutPoint,
		tx: &Transaction,
		user_key_index: u32,
	) -> anyhow::Result<BoardExitAssessment> {
		use BoardExitAssessment::*;
		let id = board_action_id(funding);
		let Some(_guard) = self.inner.lock_manager.try_lock(&id).await? else {
			return Ok(Waiting);
		};
		let local_evidence = self.confirmed_board_for_exit(funding, tx, user_key_index);
		let Some(mut confirmed) = bark_runtime::timeout(BOARD_EVIDENCE_TIMEOUT, local_evidence)
			.await.context("checking the original board evidence timed out")??
		else {
			return Ok(Waiting);
		};

		let previous_attempt = match confirmed.board.recovery {
			BoardRecovery::Pending => 0,
			BoardRecovery::Registering { attempt } | BoardRecovery::RegistrationFailed { attempt, .. } => attempt,
			BoardRecovery::ExitSelected { failure } => {
				return Ok(if self.board_exit_path_available(&confirmed).await? {
					Ready(Box::new(confirmed.candidate(failure, true)))
				} else {
					PathUnavailable
				});
			}
			BoardRecovery::Registered => return Ok(Waiting),
		};
		let attempt = previous_attempt
			.checked_add(1)
			.context("board registration attempt overflow")?;
		// Invalidate any earlier receipt even when this pass is interrupted or
		// hits a local error before the server responds.
		confirmed.board.set_recovery(self, BoardRecovery::Registering { attempt }).await?;

		let failure = match &confirmed.board.stored {
			Some(stored) => match bark_runtime::timeout(REGISTRATION_TIMEOUT, v2::register(self, stored)).await {
				Err(_) => Some(BoardRegistrationFailure::ServerUnavailable),
				Ok(Ok(response)) if response.trusted => None,
				Ok(Ok(_)) => Some(BoardRegistrationFailure::RegistrationUnconfirmed),
				Ok(Err(error)) if connection_unavailable(&error) => Some(BoardRegistrationFailure::ServerUnavailable),
				Ok(Err(error)) => Some(error.downcast_ref::<tonic::Status>()
					.map(|status| registration_failure(status.code()))
					.unwrap_or(BoardRegistrationFailure::RegistrationUnconfirmed)),
			},
			None => self.retry_confirmed_board_registration(&confirmed.proof).await?,
		};
		let Some(failure) = failure else {
			confirmed.board.set_recovery(self, BoardRecovery::Registered).await?;
			match (&confirmed.board.action, &confirmed.board.stored) {
				(WalletActionCheckpoint::BoardLegacy(board), None) => {
					super::finish_registration(self, board).await?;
				}
				(WalletActionCheckpoint::Board(board), Some(stored)) => {
					v2::finish_registration(self, board, stored).await.map_err(|error| match error {
						crate::actions::AdvanceError::Abort(error) | crate::actions::AdvanceError::Retry(error) => error,
					})?;
				}
				_ => unreachable!("only board checkpoints are returned by protected_board"),
			}
			self.stop_wallet_action(&id).await?;
			return Ok(Waiting);
		};
		confirmed.board.set_recovery(self, BoardRecovery::RegistrationFailed { attempt, failure }).await?;
		if !self.board_exit_path_available(&confirmed).await? {
			return Ok(PathUnavailable);
		}
		if let Some(deadline) = registration_retry_deadline(self.config(), &confirmed.vtxo.vtxo, attempt, failure)
			&& confirmed.tip_height < deadline
			&& TipSource::tip_ref(self.chain().as_ref()).await?.height < deadline
		{
			return Ok(RetryingRegistration);
		}
		Ok(Ready(Box::new(confirmed.candidate(failure, false))))
	}

	/// Fixed maintenance only, after exit costs and fee funding were checked.
	/// Recheck the original funding and lock, then hand off through the checked
	/// exit owner. Returns true once that owner tracks this exit.
	pub async fn start_board_exit(
		&self,
		candidate: &BoardExitCandidate,
		tx: &Transaction,
		user_key_index: u32,
	) -> anyhow::Result<bool> {
		let id = board_action_id(candidate.funding);
		let Some(_guard) = self.inner.lock_manager.try_lock(&id).await? else {
			return Ok(false);
		};
		let Some(mut confirmed) = self
			.confirmed_board_for_exit(candidate.funding, tx, user_key_index)
			.await?
		else {
			return Ok(false);
		};
		if confirmed.board.recovery != candidate.recovery
			|| confirmed.vtxo != candidate.vtxo
			|| confirmed.confirmed_at != candidate.confirmed_at
			|| !self.board_exit_path_available(&confirmed).await?
		{
			return Ok(false);
		}
		if let BoardRecovery::RegistrationFailed { attempt, failure } = confirmed.board.recovery {
			if registration_retry_deadline(self.config(), &confirmed.vtxo.vtxo, attempt, failure)
				.is_some_and(|deadline| confirmed.tip_height < deadline)
			{
				return Ok(false);
			}
			// This write freezes cooperative registration before checked exit
			// handoff. A crash before handoff retries this decision from disk.
			confirmed.board.set_recovery(self, BoardRecovery::ExitSelected { failure }).await?;
		}
		self.exit_mgr().start_exit_for_reviewed_vtxos(&[confirmed.vtxo]).await?;
		if let Err(error) = self.inner.movements.update_movement(
			confirmed.board.movement_id,
			MovementUpdate::new().exited_vtxo(confirmed.board.vtxo_id),
		).await {
			log::warn!(
				"Board {} exit committed before its movement could be updated: {error:#}",
				confirmed.board.action.id()
			);
		}
		Ok(true)
	}

	/// Authenticate the board without contacting Ark. Its terms, proof and
	/// funding must belong to its original durable action and wallet key.
	async fn confirmed_board_for_exit(
		&self,
		funding: OutPoint,
		tx: &Transaction,
		user_key_index: u32,
	) -> anyhow::Result<Option<ConfirmedBoard>> {
		let id = board_action_id(funding);
		let Some(board) = self.protected_board(&id).await? else {
			return Ok(None);
		};
		if !board.confirming || board.recovery == BoardRecovery::Registered {
			return Ok(None);
		}
		ensure!(
			board.signed_funding()?.as_ref() == Some(tx),
			"board checkpoint does not match its original signed funding"
		);
		let vtxo = self.get_vtxo_by_id(board.vtxo_id).await?;
		if vtxo.state
			!= (VtxoState::Locked {
				holder: Some(board.holder.clone()),
			}) || self.inner.db.get_exit_vtxo_entry(&board.vtxo_id).await?.is_some()
		{
			return Ok(None);
		}

		let chain = self.chain();
		let tip = TipSource::tip_ref(chain.as_ref()).await?;
		// A chosen exit keeps ownership across expiry and can finish handoff
		// after a reorg, once the exact funding again qualifies on this chain.
		if !matches!(board.recovery, BoardRecovery::ExitSelected { .. })
			&& !within_exit_window(self.config(), &vtxo.vtxo, tip.height, self.inner.externally_managed_board_exits)
		{
			return Ok(None);
		}
		let Some(confirmed_at) = canonical_confirmation(chain.as_ref(), tip, funding.txid, board.required).await? else {
			return Ok(None);
		};

		let movement = self
			.board_movement(funding)
			.await?
			.context("original board movement missing")?;
		if movement.status != MovementStatus::Pending {
			return Ok(None);
		}
		ensure!(
			movement.id == board.movement_id
				&& movement.subsystem.is_subsystem(Subsystem::BOARD)
				&& movement.subsystem.kind == BoardMovement::Board.to_string()
				&& movement.output_vtxos.as_slice() == [board.vtxo_id]
				&& movement.metadata.get("chain_anchor") == Some(&serde_json::to_value(funding)?),
			"board movement does not match the original funding and VTXO"
		);
		let proof = self
			.board_exit_proof(funding, tx, user_key_index)
			.await?
			.context("original board proof missing")?;
		ensure!(
			proof.to_bare() == vtxo.vtxo && proof.amount() == board.amount,
			"original board proof does not match the stored VTXO"
		);
		let threshold_height = exit_threshold(self.config(), &vtxo.vtxo);
		Ok(Some(ConfirmedBoard {
			board,
			vtxo,
			proof,
			confirmed_at,
			tip_height: tip.height,
			threshold_height,
		}))
	}

	/// The unspent path is a condition on incurring exit fees. Even if this
	/// observation fails, the board can still complete cooperative registration.
	async fn board_exit_path_available(&self, board: &ConfirmedBoard) -> anyhow::Result<bool> {
		board
			.proof
			.check_standard()
			.context("board has no standard exit path")?;
		let chain = self.chain();
		let check_path = async {
			Ok(chain.confirmed_output_unspent(board.proof.chain_anchor()).await?
				&& chain.block_ref(board.confirmed_at.height).await? == board.confirmed_at)
		};
		bark_runtime::timeout(BOARD_EVIDENCE_TIMEOUT, check_path)
			.await.context("checking the original board exit path timed out")?
	}

	/// Recheck the original funding gate if a reorg occurred between marking a
	/// protected board and signing its first fee child. An already broadcast
	/// exact exit keeps its ordinary CPFP lifecycle.
	#[cfg(feature = "onchain-bdk")]
	pub(crate) async fn board_allows_first_exit_cpfp(
		&self,
		vtxo_id: ark::VtxoId,
		exit_txid: Txid,
	) -> anyhow::Result<bool> {
		if !self.inner.externally_managed_board_exits {
			return Ok(true);
		}
		let funding = self.get_vtxo_by_id(vtxo_id).await?.chain_anchor();
		let Some(board) = self.protected_board(&board_action_id(funding)).await? else {
			return Ok(true);
		};
		if board.vtxo_id != vtxo_id || !matches!(board.recovery, BoardRecovery::ExitSelected { .. }) {
			return Ok(true);
		}
		let required = board.required;
		let chain = self.chain();
		match chain.tx_status(exit_txid).await? {
			TxStatus::Mempool | TxStatus::Confirmed(_) => return Ok(true),
			TxStatus::NotFound => {}
		}
		let tip = TipSource::tip_ref(chain.as_ref()).await?;
		let Some(confirmed) = canonical_confirmation(chain.as_ref(), tip, funding.txid, required).await? else {
			return Ok(false);
		};
		Ok(chain.confirmed_output_unspent(funding).await? && chain.block_ref(confirmed.height).await? == confirmed)
	}

	async fn retry_confirmed_board_registration(
		&self,
		proof: &Vtxo<Full>,
	) -> anyhow::Result<Option<BoardRegistrationFailure>> {
		use BoardRegistrationFailure::{RegistrationUnconfirmed, ServerUnavailable};
		let cell = self.server_cell();
		let mut server = match cell.get() {
			Some(server) => server.clone(),
			None => {
				let network = self.properties().await?.network;
				let connect = Self::connect_to_server(self.config(), network);
				match bark_runtime::timeout(REGISTRATION_TIMEOUT, connect).await {
					Err(_) => return Ok(Some(ServerUnavailable)),
					Ok(Err(error)) if connection_unavailable(&error) => return Ok(Some(ServerUnavailable)),
					Ok(Err(_)) => return Ok(Some(RegistrationUnconfirmed)),
					Ok(Ok(server)) => server,
				}
			}
		};
		// The exit uses the separately validated, pinned board proof. A server
		// that fails verification receives no registration request. Local
		// storage failures still propagate as errors.
		if let Err(error) = self.verify_server_connection(&server).await {
			if error.is::<ServerIdentityMismatch>() || error.is::<ServerMailboxIdentityMismatch>()
				|| error.is::<UnsafeArkInfo>()
			{
				return Ok(Some(RegistrationUnconfirmed));
			}
			return Err(error);
		}
		if cell.get().is_none() {
			let _ = cell.set(server.clone());
		}
		match bark_runtime::timeout(REGISTRATION_TIMEOUT, register_rpc(&mut server, proof)).await {
			Err(_) => Ok(Some(ServerUnavailable)),
			Ok(Ok(())) => Ok(None),
			Ok(Err(status)) => Ok(Some(registration_failure(status.code()))),
		}
	}
}

async fn canonical_confirmation(
	chain: &ChainSource,
	tip: BlockRef,
	txid: Txid,
	required: u32,
) -> anyhow::Result<Option<BlockRef>> {
	let TxStatus::Confirmed(confirmed) = chain.tx_status(txid).await? else {
		return Ok(None);
	};
	if confirmations(tip.height, confirmed.height).is_none_or(|count| count < required.max(1))
		|| chain.block_ref(confirmed.height).await? != confirmed
		|| chain.block_ref(tip.height).await? != tip
	{
		return Ok(None);
	}
	Ok(Some(confirmed))
}

fn connection_unavailable(error: &anyhow::Error) -> bool {
	match error.downcast_ref::<ConnectError>() {
		#[cfg(feature = "native")]
		Some(ConnectError::CreateEndpoint(CreateEndpointError::Connect(_))) => true,
		Some(
			ConnectError::Handshake(status)
			| ConnectError::GetArkInfo(status)
			| ConnectError::GetOffboardFeeRate(status),
		) => unavailable(status.code()),
		_ => false,
	}
}

fn unavailable(code: Code) -> bool {
	matches!(code, Code::Unavailable | Code::DeadlineExceeded)
}

fn registration_failure(code: Code) -> BoardRegistrationFailure {
	match code {
		Code::InvalidArgument
		| Code::FailedPrecondition
		| Code::NotFound
		| Code::PermissionDenied
		| Code::Unimplemented => BoardRegistrationFailure::ServerRejected,
		code if unavailable(code) => BoardRegistrationFailure::ServerUnavailable,
		_ => BoardRegistrationFailure::RegistrationUnconfirmed,
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use ark::test_util::dummy::DummyTestVtxoSpec;
	use bitcoin::Network;

	#[test]
	fn board_exit_window_respects_refresh_floor_and_actual_csv_delay() {
		let cases = [
			(Network::Bitcoin, 288, 96, 288),
			(Network::Bitcoin, 288, 300, 312),
			(Network::Regtest, 12, 24, 36),
			(Network::Signet, 12, 1, 13),
		];
		for (network, refresh, csv, expected) in cases {
			let mut config = Config::network_default(network);
			config.vtxo_refresh_expiry_threshold = BlockDelta::new(refresh);
			let expiry = 10_000u32;
			let (_, proof) = DummyTestVtxoSpec {
				expiry_height: expiry.into(),
				exit_delta: BlockDelta::new(csv),
				..Default::default()
			}
			.build();
			let vtxo = proof.to_bare();
			assert_eq!(exit_threshold(&config, &vtxo), BlockHeight::new(expiry - expected));
			assert!(!within_exit_window(&config, &vtxo, (expiry - expected - 1).into(), true));
			assert!(within_exit_window(&config, &vtxo, (expiry - expected).into(), true));
			assert!(within_exit_window(&config, &vtxo, expiry.into(), true));
			assert!(within_exit_window(&config, &vtxo, (expiry + 1).into(), true));
			assert!(!within_exit_window(&config, &vtxo, expiry.into(), false));
		}
	}

	#[test]
	fn board_funding_confirmations_require_an_observed_block_at_or_below_tip() {
		assert_eq!(confirmations(100.into(), 99.into()), Some(2));
		assert_eq!(confirmations(100.into(), 100.into()), Some(1));
		assert_eq!(confirmations(100.into(), 101.into()), None);
		assert_eq!(confirmations(u32::MAX.into(), 0.into()), None);
	}

	#[test]
	fn registration_outcomes_preserve_rejection_and_availability() {
		use BoardRegistrationFailure::*;
		for code in [Code::Unavailable, Code::DeadlineExceeded] {
			assert_eq!(registration_failure(code), ServerUnavailable);
		}
		for code in [Code::FailedPrecondition, Code::InvalidArgument, Code::PermissionDenied, Code::Unimplemented] {
			assert_eq!(registration_failure(code), ServerRejected);
		}
		for code in [Code::AlreadyExists, Code::Internal, Code::Unknown, Code::ResourceExhausted] {
			assert_eq!(registration_failure(code), RegistrationUnconfirmed);
		}
	}

	#[test]
	fn only_one_retry_of_an_unconfirmed_registration_is_preferred_before_the_hard_height() {
		use BoardRegistrationFailure::*;
		let config = Config::network_default(Network::Bitcoin);
		let (_, proof) = DummyTestVtxoSpec {
			expiry_height: 10_000.into(),
			exit_delta: BlockDelta::new(96),
			..Default::default()
		}.build();
		let vtxo = proof.to_bare();
		let deadline = registration_retry_deadline(&config, &vtxo, 1, RegistrationUnconfirmed);
		assert_eq!(deadline, Some(9_892.into()));
		assert!(exit_threshold(&config, &vtxo) < deadline.unwrap());
		assert_eq!(registration_retry_deadline(&config, &vtxo, 2, RegistrationUnconfirmed), None);
		assert_eq!(registration_retry_deadline(&config, &vtxo, 1, ServerRejected), None);
		assert_eq!(registration_retry_deadline(&config, &vtxo, 1, ServerUnavailable), None);
	}
}
