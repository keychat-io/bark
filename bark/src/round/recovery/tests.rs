use super::*;
use crate::lock_manager::memory::MemoryLockManager;
use crate::persist::{sqlite::SqliteClient, BarkPersister};
use crate::{Config, OpenWalletArgs, WalletProperties, WalletSeed};
use ark::tree::signed::HashlockVersion;
use ark::vtxo::policy::VtxoPolicy;
use futures::future::BoxFuture;
use server_rpc::tonic::{self, body::Body, codegen::http};
use std::convert::Infallible;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(feature = "onchain-bdk")]
#[path = "../../actions/board/protection_tests.rs"]
mod board_protection_tests;

#[path = "../../actions/offboard/recovery_tests.rs"]
mod offboard_recovery_tests;

#[path = "../../actions/lightning/recovery_tests.rs"]
mod lightning_recovery_tests;

const KEY: &str = "pw:disposable-refresh-recovery";

struct RpcState {
    spend_state_override: parking_lot::Mutex<Option<i32>>,
	transport_key: parking_lot::Mutex<Option<Keypair>>,
	xpub_recovery: parking_lot::Mutex<Option<protos::RecoverVtxosByXpubResponse>>,
	xpub_requests: parking_lot::Mutex<Vec<protos::RecoverVtxosByXpubRequest>>,
	tip: AtomicUsize,
	recovery_vtxos: parking_lot::Mutex<HashMap<ark::VtxoId, Vec<u8>>>,
	chain_txs: parking_lot::Mutex<HashMap<String, Vec<u8>>>,
	batch_unavailable: AtomicBool,
	unary_fetches: AtomicUsize,
	acknowledge: AtomicBool,
	spent_inputs: parking_lot::Mutex<HashSet<ark::VtxoId>>,
	server: Keypair,
	cosign: Keypair,
	user_cosign: Keypair,
	submits: AtomicUsize,
	statuses: AtomicUsize,
	status_unavailable: AtomicBool,
	wrong_inputs: AtomicBool,
	wrong_outputs: AtomicBool,
	reject_next_submission: AtomicBool,
	hold_registration: AtomicBool,
	offboard_split_cosigns: AtomicUsize,
	offboard_registration_unavailable: AtomicBool,
	lightning_claim_accepted: AtomicBool,
	lightning_claim_unavailable: AtomicBool,
	lightning_delivery_unavailable: AtomicBool,
	offboard_broadcasts: parking_lot::Mutex<Vec<String>>,
	registration_entered: tokio::sync::Notify,
	registration_release: tokio::sync::Notify,
	hold_recovery_post: AtomicBool,
	recovery_post_entered: tokio::sync::Notify,
	recovery_post_release: tokio::sync::Notify,
	recovery_posts: parking_lot::Mutex<Vec<Vec<Vec<u8>>>>,
	accepted: parking_lot::Mutex<Option<protos::RoundParticipationStatusResponse>>,
	status_replies: parking_lot::Mutex<HashMap<UnlockHash, protos::RoundParticipationStatusResponse>>,
	messages: parking_lot::Mutex<Vec<protos::mailbox_server::MailboxMessage>>,
}

impl RpcState {
	fn new() -> Self {
		Self {
            spend_state_override:parking_lot::Mutex::new(None),
			transport_key: parking_lot::Mutex::new(None),
			xpub_recovery: parking_lot::Mutex::new(None),
			xpub_requests: parking_lot::Mutex::new(Vec::new()),
			tip: AtomicUsize::new(100_000),
			recovery_vtxos: parking_lot::Mutex::new(HashMap::new()),
			chain_txs: parking_lot::Mutex::new(HashMap::new()),
			batch_unavailable: AtomicBool::new(false), unary_fetches: AtomicUsize::new(0),
			acknowledge: AtomicBool::new(false),
			spent_inputs: parking_lot::Mutex::new(HashSet::new()),
			server: *ark::test_util::dummy::DUMMY_SERVER_KEY,
			cosign: Keypair::new(&SECP, &mut rand::thread_rng()),
			user_cosign: Keypair::new(&SECP, &mut rand::thread_rng()),
			submits: AtomicUsize::new(0),
			statuses: AtomicUsize::new(0),
			status_unavailable: AtomicBool::new(false),
			wrong_inputs: AtomicBool::new(false),
			wrong_outputs: AtomicBool::new(false),
			reject_next_submission: AtomicBool::new(false),
			accepted: parking_lot::Mutex::new(None),
			status_replies: parking_lot::Mutex::new(HashMap::new()),
			hold_registration: AtomicBool::new(false),
			offboard_split_cosigns: AtomicUsize::new(0),
			offboard_registration_unavailable: AtomicBool::new(false),
			lightning_claim_accepted: AtomicBool::new(false),
			lightning_claim_unavailable: AtomicBool::new(false),
			lightning_delivery_unavailable: AtomicBool::new(false),
			offboard_broadcasts: parking_lot::Mutex::new(Vec::new()),
			registration_entered: tokio::sync::Notify::new(),
			registration_release: tokio::sync::Notify::new(),
			hold_recovery_post: AtomicBool::new(false),
			recovery_post_entered: tokio::sync::Notify::new(),
			recovery_post_release: tokio::sync::Notify::new(),
			recovery_posts: parking_lot::Mutex::new(Vec::new()),
			messages: parking_lot::Mutex::new(vec![]),
		}
	}
	fn info(&self) -> ArkInfo {
		let transport = self.transport_key.lock().unwrap_or(self.server);
		#[allow(deprecated)]
		ArkInfo {
			network: bitcoin::Network::Regtest,
			server_pubkey: transport.public_key(),
			mailbox_pubkey: transport.public_key(),
			round_interval: Duration::from_secs(10),
			nb_round_nonces: 4,
			max_round_participation_outputs: 4,
			max_round_participation_inputs: None,
			max_round_amount: None,
			vtxo_exit_delta: 24.into(),
			vtxo_lifetime: 1000.into(),
			htlc_send_expiry_delta: 72.into(),
			htlc_expiry_delta: 12.into(),
			max_vtxo_amount: None,
			required_board_confirmations: 1,
			max_user_invoice_cltv_delta: 100.into(),
			min_board_amount: Amount::from_sat(330),
			max_board_amount: None,
			vtxo_expiry_delta: 1000.into(),
			offboard_feerate: bitcoin::FeeRate::BROADCAST_MIN,
			max_offboard_inputs: 100,
			ln_receive_anti_dos_required: false,
			fees: ark::fees::FeeSchedule::default(),
			max_vtxo_exit_depth: 100,
			tos_link: None,
		}
	}
	fn hash(&self) -> UnlockHash {
		UnlockHash::hash(&[42; 32])
	}
}

struct Unary<F, Req>(F, PhantomData<fn(Req)>);
impl<Req, Resp, F, Fut> tonic::server::UnaryService<Req> for Unary<F, Req>
where
	F: Fn(Req) -> Fut + Send + 'static,
	Fut: std::future::Future<Output = Result<Resp, tonic::Status>> + Send + 'static,
	Req: Send + 'static,
	Resp: Send + 'static,
{
	type Response = Resp;
	type Future = BoxFuture<'static, Result<tonic::Response<Resp>, tonic::Status>>;
	fn call(&mut self, req: tonic::Request<Req>) -> Self::Future {
		let response = (self.0)(req.into_inner());
		Box::pin(async move { response.await.map(tonic::Response::new) })
	}
}

async fn unary<Req, Resp, F, Fut>(req: http::Request<Body>, handler: F) -> http::Response<Body>
where
	Req: prost::Message + Default + Send + 'static,
	Resp: prost::Message + Default + Send + 'static,
	F: Fn(Req) -> Fut + Send + 'static,
	Fut: std::future::Future<Output = Result<Resp, tonic::Status>> + Send + 'static,
{
	tonic::server::Grpc::new(tonic_prost::ProstCodec::<Resp, Req>::default())
		.unary(Unary(handler, PhantomData), req)
		.await
}

#[derive(Clone)]
struct Rpc(Arc<RpcState>);
impl tonic::server::NamedService for Rpc {
	const NAME: &'static str = "bark_server.ArkService";
}
impl tonic::codegen::Service<http::Request<Body>> for Rpc {
	type Response = http::Response<Body>;
	type Error = Infallible;
	type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;
	fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
		Poll::Ready(Ok(()))
	}
	fn call(&mut self, req: http::Request<Body>) -> Self::Future {
		let state = self.0.clone();
		Box::pin(async move {
			Ok(match req.uri().path() {
				"/bark_server.ArkService/Handshake" => {
					unary(req, |_: protos::HandshakeRequest| async {
						Ok(protos::HandshakeResponse {
							min_protocol_version: 4,
							max_protocol_version: 4,
							psa: None,
						})
					})
					.await
				}
				"/bark_server.ArkService/RecoverVtxosByXpub" => {
					unary(req, move |r: protos::RecoverVtxosByXpubRequest| {
						state.xpub_requests.lock().push(r);
						let response = state.xpub_recovery.lock().clone();
						async move {
							response
								.ok_or_else(|| tonic::Status::unimplemented("gap-limited fixture"))
						}
					})
					.await
				}
				"/bark_server.ArkService/GetVtxosByIds" => {
					unary(req, move |_: protos::GetVtxosByIdsRequest| { let state = state.clone(); async move {
						Err::<protos::GetVtxosByIdsResponse, _>(if state.batch_unavailable.load(Ordering::SeqCst) {
							tonic::Status::unavailable("batch unavailable")
						} else { tonic::Status::unimplemented("0.7 has only unary recovery") },
							)
					}}).await
				}
				"/bark_server.ArkService/GetVtxosStatusByIds" => {
					unary(req, move |_: protos::GetVtxosStatusByIdsRequest| { let state = state.clone(); async move {
						Err::<protos::GetVtxosStatusByIdsResponse, _>(if state.batch_unavailable.load(Ordering::SeqCst) {
							tonic::Status::unavailable("batch unavailable")
						} else { tonic::Status::unimplemented("0.7 has only unary recovery") },
							)
					}}).await
				}
				"/bark_server.ArkService/GetVtxo" => {
					unary(req, move |r: protos::GetVtxoRequest| { let state = state.clone(); async move {
						state.unary_fetches.fetch_add(1, Ordering::SeqCst);
						let id = ark::VtxoId::from_slice(&r.vtxo_id).unwrap();
						state.recovery_vtxos.lock().get(&id).cloned()
							.map(|vtxo| protos::GetVtxoResponse { vtxo })
							.ok_or_else(|| tonic::Status::not_found("unknown vtxo"))
					}}).await
				}
				"/bark_server.ArkService/GetVtxoStatus" => {
					unary(req, move |r: protos::GetVtxoStatusRequest| {
						let spent = state.spent_inputs.lock().contains(&ark::VtxoId::from_slice(&r.vtxo_id).unwrap());
						let unavailable = state.status_unavailable.load(Ordering::SeqCst);
                        let override_state=*state.spend_state_override.lock();
						async move {
							if unavailable {
								return Err(tonic::Status::unavailable("status unavailable"));
							}
							Ok(protos::GetVtxoStatusResponse { spend_state: override_state.unwrap_or(if spent { 2 } else { 1 }),
							}) }
					}).await
				}
				"/bark_server.ArkService/GetArkInfo" => {
					unary(req, move |_: protos::Empty| {
						let info: protos::ArkInfo = state.info().into();
						async move { Ok(info) }
					})
					.await
				}
				"/bark_server.ArkService/GetOffboardFeeRate" => {
					unary(req, |_: protos::Empty| async {
						Ok(protos::OffboardFeeRateResponse { sat_vkb: 1_000 })
					}).await
				}
				"/bark_server.ArkService/RequestArkoorCosign" => {
					use ark::arkoor::package::{ArkoorPackageBuilder, ArkoorPackageCosignRequest};
					unary(req, move |request: protos::ArkoorPackageCosignRequest| {
						let state = state.clone();
						async move {
							let request = ArkoorPackageCosignRequest::try_from(request).unwrap();
							let inputs = request.requests.iter().map(|part| {
								let bytes = state.recovery_vtxos.lock().get(&part.input).unwrap().clone();
								ark::Vtxo::deserialize(&bytes).unwrap()
							}).collect::<Vec<_>>();
							let response = ArkoorPackageBuilder::from_cosign_request(
								request.set_vtxos(inputs).unwrap(),
							).unwrap().server_cosign(&state.server).unwrap().cosign_response();
							state.offboard_split_cosigns.fetch_add(1, Ordering::SeqCst);
							Ok(protos::ArkoorPackageCosignResponse::from(response))
						}
					}).await
				}
				"/bark_server.ArkService/RegisterVtxoTransactions" => {
					unary(req, move |_: protos::RegisterVtxoTransactionsRequest| {
						let state = state.clone();
						async move {
							if state.offboard_registration_unavailable.load(Ordering::SeqCst)
								&& state.offboard_split_cosigns.load(Ordering::SeqCst) > 0
							{
								return Err(tonic::Status::unavailable("split registration temporarily unavailable"));
							}
							if state.hold_registration.load(Ordering::SeqCst) {
								state.registration_entered.notify_one();
								state.registration_release.notified().await;
							}
							Ok(protos::Empty {})
						}
					})
					.await
				}
				"/bark_server.ArkService/SubmitRoundParticipation" => {
					unary(req, move |r: protos::RoundParticipationRequest| {
						let state = state.clone();
						async move {
							state.submits.fetch_add(1, Ordering::SeqCst);
							if state.reject_next_submission.swap(false, Ordering::SeqCst) {
								let mut rejection =
									tonic::Status::invalid_argument("input rejected");
								let id =
									ark::VtxoId::from_slice(&r.input_vtxos[0].vtxo_id).unwrap();
								rejection
									.metadata_mut()
									.insert("identifiers", id.to_string().parse().unwrap());
								return Err(rejection);
							}
							let outputs = r
								.vtxo_requests
								.iter()
								.map(|r| VtxoRequest {
									amount: Amount::from_sat(r.amount),
									policy: VtxoPolicy::deserialize(&r.policy).unwrap(),
								})
								.collect::<Vec<_>>();
							let (tree, funding) = ark::test_util::build_signed_tree(
								HashlockVersion::V1,
								outputs,
								&state.user_cosign,
								&state.server,
								&state.cosign,
								state.hash(),
							);
							*state.accepted.lock() =
								Some(protos::RoundParticipationStatusResponse {
									status: protos::RoundParticipationStatus::RoundPartIssued
										as i32,
									input_vtxo_ids: r
										.input_vtxos
										.into_iter()
										.map(|v| v.vtxo_id)
										.collect(),
									round_funding_tx: Some(bitcoin::consensus::serialize(&funding)),
									output_vtxos: tree
										.into_cached_tree()
										.output_vtxos()
										.map(|v| v.serialize())
										.collect(),
									unlock_preimage: None,
									scheduled_height: r.scheduled_height,
								});
							if state.acknowledge.load(Ordering::SeqCst) {
								return Ok(protos::RoundParticipationResponse { unlock_hash: state.hash().to_byte_array().to_vec(),
								});
							}
							// The actual transport accepted the request, then loses the response.
							Err::<protos::RoundParticipationResponse, _>(
								tonic::Status::unavailable("accepted; response lost"),
							)
						}
					})
					.await
				}
				"/bark_server.ArkService/RoundParticipationStatus" => {
					unary(req, move |r: protos::RoundParticipationStatusRequest| {
						let state = state.clone();
						async move {
							state.statuses.fetch_add(1, Ordering::SeqCst);
							if state.status_unavailable.load(Ordering::SeqCst) {
								return Err(tonic::Status::unavailable("offline"));
							}
							let hash = UnlockHash::from_slice(&r.unlock_hash).unwrap();
							if let Some(reply) = state.status_replies.lock().get(&hash).cloned() {
								return Ok(reply);
							}
							if r.unlock_hash != state.hash().to_byte_array() {
								return Err(tonic::Status::not_found("other round"));
							}
							let mut response = state.accepted.lock().clone().unwrap();
							if state.wrong_inputs.load(Ordering::SeqCst) {
								response.input_vtxo_ids.push(vec![1; 36]);
							}
							if state.wrong_outputs.load(Ordering::SeqCst) {
								response.output_vtxos.clear();
							}
							Ok(response)
						}
					})
					.await
				}
				"/mailbox_server.MailboxService/PostRecoveryVtxoIds" => {
					unary(req, move |r: protos::mailbox_server::PostRecoveryVtxoIdsRequest| {
						let state = state.clone();
						async move {
							state.recovery_posts.lock().push(r.vtxo_ids);
							if state.hold_recovery_post.load(Ordering::SeqCst) {
								state.recovery_post_entered.notify_one();
								state.recovery_post_release.notified().await;
							}
							// An unavailable recovery mailbox must remain best-effort.
							Err::<protos::Empty, _>(tonic::Status::unavailable("recovery unavailable"))
						}
					})
					.await
				}
				"/mailbox_server.MailboxService/ReadMailbox" => {
					unary(req, move |r: protos::mailbox_server::MailboxRequest| {
						let messages = state
							.messages
							.lock()
							.iter()
							.filter(|m| m.checkpoint > r.checkpoint)
							.cloned()
							.collect();
						async move {
							Ok(protos::mailbox_server::MailboxMessages {
								messages,
								have_more: false,
							})
						}
					})
					.await
				}
				"/bark_server.ArkService/ClaimLightningReceive" => {
					use ark::arkoor::package::{ArkoorPackageBuilder, ArkoorPackageCosignRequest};
					unary(req, move |request: protos::ClaimLightningReceiveRequest| {
						let state = state.clone();
						async move {
							if state.lightning_claim_unavailable.load(Ordering::SeqCst) {
								return Err(tonic::Status::unavailable("cooperative claim retry"));
							}
							if !state.lightning_claim_accepted.load(Ordering::SeqCst) {
								return Err(tonic::Status::invalid_argument("cooperative claim refused"));
							}
							let request = ArkoorPackageCosignRequest::try_from(request.cosign_request.unwrap()).unwrap();
							let inputs = request.requests.iter().map(|part| {
								let bytes = state.recovery_vtxos.lock().get(&part.input).unwrap().clone();
								ark::Vtxo::deserialize(&bytes).unwrap()
							}).collect::<Vec<_>>();
							let response = ArkoorPackageBuilder::from_cosign_request(request.set_vtxos(inputs).unwrap())
								.unwrap().server_cosign(&state.server).unwrap().cosign_response();
							Ok(protos::ArkoorPackageCosignResponse::from(response))
						}
					}).await
				}
				"/mailbox_server.MailboxService/PostArkoorMessage" => {
					unary(req, move |_: protos::mailbox_server::PostArkoorMessageRequest| {
						let unavailable = state.lightning_delivery_unavailable.load(Ordering::SeqCst);
						async move {
							if unavailable {
								return Err(tonic::Status::unavailable("mailbox temporarily unreachable"));
							}
							Ok(protos::Empty {})
						}
					}).await
				}
				_ => tonic::Status::unimplemented("fixture route").into_http(),
			})
		})
	}
}

struct Fixture {
	dir: tempfile::TempDir,
	state: Arc<RpcState>,
	rpc_address: String,
	chain_address: String,
	tasks: Vec<tokio::task::JoinHandle<()>>,
}
impl Drop for Fixture {
	fn drop(&mut self) {
		for task in &self.tasks {
			task.abort();
		}
	}
}
impl Fixture {
	async fn new() -> Self {
		let state = Arc::new(RpcState::new());
		let rpc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let rpc_address = format!("http://{}", rpc.local_addr().unwrap());
		let incoming = futures::stream::unfold(rpc, |listener| async {
			Some((listener.accept().await.map(|(s, _)| s), listener))
		});
		let service = Rpc(state.clone());
		let grpc = tokio::spawn(async move {
			tonic::transport::Server::builder()
				.serve_with_incoming(service, incoming)
				.await
				.unwrap();
		});
		let chain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let chain_address = format!("http://{}", chain.local_addr().unwrap());
		let http_state = state.clone();
		let http = tokio::spawn(async move {
			loop {
				let (mut stream, _) = chain.accept().await.unwrap();
				let state = http_state.clone();
				tokio::spawn(async move {
					let mut buf = [0; 4096];
					let size = stream.read(&mut buf).await.unwrap();
					let request = String::from_utf8_lossy(&buf[..size]);
					let path = request.split_whitespace().nth(1).unwrap_or("");
					if request.starts_with("POST /tx ") {
						let (headers, body) = request.split_once("\r\n\r\n").unwrap();
						let length = headers.lines().find_map(|line| {
							let (name, value) = line.split_once(':')?;
							name.eq_ignore_ascii_case("Content-Length").then(|| value.trim().parse::<usize>().unwrap())
						}).unwrap();
						let mut body = body.as_bytes().to_vec();
						if body.len() < length {
							let remaining = length - body.len();
							let offset = body.len();
							body.resize(length, 0);
							stream.read_exact(&mut body[offset..offset + remaining]).await.unwrap();
						}
						state.offboard_broadcasts.lock().push(String::from_utf8(body).unwrap());
					}
					let known_tx = state.chain_txs.lock().get(path).cloned();
					let body = if let Some(tx) = &known_tx { tx.clone() } else if path == "/blocks/tip/height" {
						state.tip.load(Ordering::SeqCst).to_string().into_bytes()
					} else {
						bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
							.block_hash()
							.to_string().into_bytes()
					};
					let status = if path.starts_with("/tx/") && known_tx.is_none() {
						"404 Not Found"
					} else {
						"200 OK"
					};
					let reply = format!(
						"HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
						status,
						body.len()
					);
					stream.write_all(reply.as_bytes()).await.unwrap();
					stream.write_all(&body).await.unwrap();
				});
			}
		});
		Self {
			dir: tempfile::tempdir().unwrap(),
			state,
			rpc_address,
			chain_address,
			tasks: vec![grpc, http],
		}
	}
	fn db(&self) -> Arc<SqliteClient> {
		Arc::new(SqliteClient::open_with_key(self.dir.path().join("wallet.db"), KEY).unwrap())
	}
	async fn open(&self) -> Wallet {
		self.open_with_board_policy(false).await
	}
	async fn open_with_board_policy(&self, externally_managed_board_exits: bool) -> Wallet {
		self.open_with_policies(externally_managed_board_exits, false).await
	}

	async fn open_with_policies(
		&self,
		externally_managed_board_exits: bool,
		daemon_auto_refresh: bool,
	) -> Wallet {
		let network = bitcoin::Network::Regtest;
		let seed = WalletSeed::new_from_seed(network, &[7; 64]);
		let db = self.db();
		if db.read_properties().await.unwrap().is_none() {
			db.init_wallet(&WalletProperties {
				network,
				fingerprint: seed.fingerprint(),
				server_pubkey: Some(self.state.server.public_key()),
				server_mailbox_pubkey: Some(self.state.server.public_key()),
			})
			.await
			.unwrap();
		}
		let mut config = Config::network_default(network);
		config.daemon_auto_refresh = daemon_auto_refresh;
		config.vtxo_refresh_expiry_threshold = 144.into();
		config.server_address = self.rpc_address.clone();
		config.esplora_address = Some(self.chain_address.clone());
		Wallet::open(
			network,
			seed,
			config,
			OpenWalletArgs {
				externally_managed_board_exits,
				run_daemon: false,
				create_if_not_exists: false,
				persister: Some(db),
				lock_manager: Some(Box::new(MemoryLockManager::new())),
				..Default::default()
			},
		)
		.await
		.unwrap()
	}
	async fn participation(&self, wallet: &Wallet) -> RoundParticipation {
		let (user, _) = wallet.derive_store_next_keypair().await.unwrap();
		let (_, input) = ark::test_util::dummy::DummyTestVtxoSpec {
			amount: Amount::from_sat(20_000),
			fee: Amount::from_sat(1_000),
			user_keypair: user,
			server_keypair: self.state.server,
			expiry_height: 100_100.into(),
			exit_delta: 24.into(),
		}
		.build();
		wallet
			.store_spendable_vtxos(&[input.clone()])
			.await
			.unwrap();
		RoundParticipation {
			inputs: vec![input],
			outputs: vec![
				VtxoRequest {
					amount: Amount::from_sat(9_000),
					policy: VtxoPolicy::new_pubkey(user.public_key()),
				},
				VtxoRequest {
					amount: Amount::from_sat(9_995),
					policy: VtxoPolicy::new_pubkey(user.public_key()),
				},
			],
			unblinded_mailbox_id: None,
		}
	}
	async fn submit_lost(&self, wallet: &Wallet) -> MovementId {
		let part = self.participation(wallet).await;
		let err = wallet
			.join_delegated_round_identified(
				part,
				Some(RoundMovement::Refresh),
				None,
				Some("test-original"),
			)
			.await
			.err()
			.unwrap();
		err.downcast_ref::<crate::RefreshSubmissionRecoveryRequired>()
			.unwrap()
			.movement_id
	}
	fn message(&self, checkpoint: u64) -> protos::mailbox_server::MailboxMessage {
		protos::mailbox_server::MailboxMessage {
			checkpoint,
			message: Some(
				protos::mailbox_server::mailbox_message::Message::RoundParticipationCompleted(
					protos::mailbox_server::RoundParticipationCompleted {
						unlock_hash: self.state.hash().to_byte_array().to_vec(),
						..Default::default()
					},
				),
			),
		}
	}
}

#[tokio::test]
async fn refresh_recovery_actual_lost_rpc_response_reopens_original_without_resubmit() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	assert!(wallet.pending_round_states().await.unwrap().is_empty());
	f.state.messages.lock().push(f.message(1));
	drop(wallet);
	let wallet = f.open().await;
	assert!(wallet.reconcile_pending_refresh_movements().await.unwrap());
	let states = wallet.pending_round_states().await.unwrap();
	assert_eq!(states.len(), 1);
	assert_eq!(states[0].state().movement_id(), Some(mid));
	assert_eq!(wallet.history().await.unwrap().len(), 1);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().status,
		MovementStatus::Pending
	);
	assert!(
		wallet
			.process_mailbox_message(f.message(1))
			.await
			.is_continue()
	);
	assert!(
		wallet
			.process_mailbox_message(f.message(2))
			.await
			.is_continue()
	);
	assert!(wallet.reconcile_pending_refresh_movements().await.unwrap());
	assert_eq!(wallet.pending_round_states().await.unwrap().len(), 1);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refresh_recovery_hints_survive_offline_and_do_not_wait_for_progress_mutex() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	f.state.status_unavailable.store(true, Ordering::SeqCst);
	let guard = wallet.refresh_recovery_lock().await.unwrap();
	assert!(
		tokio::time::timeout(
			Duration::from_secs(1),
			wallet.process_mailbox_message(f.message(3))
		)
		.await
		.unwrap()
		.is_continue()
	);
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 3);
	drop(guard);
	assert!(wallet.reconcile_pending_refresh_movements().await.is_err());
	let checks =
		wallet.history_movement(mid).await.unwrap().metadata["keychat_refresh_notification_checks"]
			.clone();
	let queries = f.state.statuses.load(Ordering::SeqCst);
	assert!(
		wallet
			.process_mailbox_message(f.message(4))
			.await
			.is_continue()
	);
	assert!(wallet.reconcile_pending_refresh_movements().await.is_err());
	assert_eq!(f.state.statuses.load(Ordering::SeqCst), queries);
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().metadata["keychat_refresh_notification_checks"],
		checks
	);
}

#[tokio::test]
async fn refresh_recovery_round_write_failure_reopens_from_saved_checkpoint_and_history_cursor_is_separate()
 {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	f.state.messages.lock().push(f.message(7));
	f.db().store_mailbox_checkpoint(20).await.unwrap(); // Old version consumed the notification.
	let sql = rusqlite::Connection::open(f.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery")
		.unwrap();
	sql.execute_batch("CREATE TRIGGER fail_round BEFORE INSERT ON bark_round_state BEGIN SELECT RAISE(FAIL, 'injected round write'); END;").unwrap();
	assert!(wallet.reconcile_pending_refresh_movements().await.is_err());
	assert!(
		wallet
			.history_movement(mid)
			.await
			.unwrap()
			.metadata
			.contains_key("delegated_round_state")
	);
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 20);
	sql.execute_batch("DROP TRIGGER fail_round").unwrap();
	drop(sql);
	drop(wallet);
	let wallet = f.open().await;
	assert!(wallet.reconcile_pending_refresh_movements().await.unwrap());
	assert_eq!(wallet.pending_round_states().await.unwrap().len(), 1);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refresh_recovery_safe_exit_retains_reservation_and_late_notification_cannot_resume() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let candidates = wallet.force_exit_vtxos().await.unwrap();
	let ids = candidates.iter().map(|v| v.id()).collect::<Vec<_>>();
	assert_eq!(ids.len(), 1);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert!(wallet.start_force_exit(vec![]).await.is_err());
	wallet.start_force_exit(ids.clone()).await.unwrap();
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await, ids);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert!(
		wallet
			.process_mailbox_message(f.message(8))
			.await
			.is_continue()
	);
	assert!(!wallet.reconcile_pending_refresh_movements().await.unwrap());
	assert!(wallet.pending_round_states().await.unwrap().is_empty());
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().status,
		MovementStatus::Canceled
	);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refresh_recovery_legacy_or_possible_forfeit_remains_blocked() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	wallet.update_history_metadata(mid, &serde_json::json!({"keychat_refresh_rpc_started": null})).await.unwrap();
	assert!(wallet.reconcile_pending_refresh_movements().await.is_err());
	for patch in [
		serde_json::json!({"keychat_refresh_safety_version": null, "keychat_refresh_rpc_started": true}),
		serde_json::json!({"keychat_refresh_safety_version": 1, "keychat_refresh_forfeit_started": true}),
		serde_json::json!({"keychat_refresh_safety_version": null, "keychat_refresh_rpc_started": false}),
		serde_json::json!({"keychat_refresh_safety_version": 1, "keychat_refresh_forfeit_started": true}),
	] {
		wallet.update_history_metadata(mid, &patch).await.unwrap();
		assert!(wallet.reconcile_pending_refresh_movements().await.is_err());
		assert_eq!(wallet.history_movement(mid).await.unwrap().status, MovementStatus::Pending);
		assert!(wallet.force_exit_vtxos().await.unwrap().is_empty());
		assert!(
			wallet
				.start_force_exit(wallet.history_movement(mid).await.unwrap().input_vtxos)
				.await
				.is_err()
		);
		assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	}
}

#[tokio::test]
async fn refresh_recovery_display_keeps_nonstandard_and_normal_pending_round_is_readable() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let (_, dust) = ark::test_util::dummy::DummyTestVtxoSpec {
		amount: Amount::from_sat(1_100),
		fee: Amount::from_sat(1_000),
		..Default::default()
	}
	.build();
	assert!(dust.check_standard().is_err());
	wallet.store_spendable_vtxos(&[dust.clone()]).await.unwrap();
	let display = wallet.force_exit_vtxos().await.unwrap();
	assert!(display.iter().any(|v| v.id() == dust.id()));
	let m = wallet.history_movement(mid).await.unwrap();
	let part: RoundParticipation =
		serde_json::from_value(m.metadata["delegated_participation"].clone()).unwrap();
	f.db()
		.store_round_state(&RoundState::new_delegated(
			part,
			f.state.hash(),
			None,
			Some(mid),
		))
		.await
		.unwrap();
	let display = wallet.force_exit_vtxos().await.unwrap();
	assert_eq!(
		display.iter().map(|v| v.id()).collect::<Vec<_>>(),
		vec![dust.id()]
	);
	assert!(wallet.start_force_exit(m.input_vtxos).await.is_err());
}

#[tokio::test]
async fn refresh_recovery_wrong_output_terms_and_other_input_scope_never_attach() {
	for wrong_inputs in [false, true] {
		let f = Fixture::new().await;
		let wallet = f.open().await;
		let mid = f.submit_lost(&wallet).await;
		f.state.wrong_inputs.store(wrong_inputs, Ordering::SeqCst);
		f.state.wrong_outputs.store(!wrong_inputs, Ordering::SeqCst);
		assert!(
			wallet
				.process_mailbox_message(f.message(5))
				.await
				.is_continue()
		);
		assert!(wallet.reconcile_pending_refresh_movements().await.is_err());
		assert!(wallet.pending_round_states().await.unwrap().is_empty());
		assert!(
			!wallet
				.history_movement(mid)
				.await
				.unwrap()
				.metadata
				.contains_key("delegated_round_state")
		);
		assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
		assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn refresh_recovery_failed_hint_write_keeps_mailbox_cursor_for_reopen() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let sql = rusqlite::Connection::open(f.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery")
		.unwrap();
	sql.execute_batch("CREATE TRIGGER fail_hint BEFORE UPDATE ON bark_movements BEGIN SELECT RAISE(FAIL, 'injected hint write'); END;").unwrap();
	assert!(
		wallet
			.process_mailbox_message(f.message(5))
			.await
			.is_break()
	);
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 0);
	sql.execute_batch("DROP TRIGGER fail_hint").unwrap();
	drop(sql);
	drop(wallet);
	let wallet = f.open().await;
	assert!(
		wallet
			.process_mailbox_message(f.message(5))
			.await
			.is_continue()
	);
	assert!(wallet.reconcile_pending_refresh_movements().await.unwrap());
	assert_eq!(
		wallet.pending_round_states().await.unwrap()[0]
			.state()
			.movement_id(),
		Some(mid)
	);
}

#[tokio::test]
async fn refresh_recovery_hint_budget_rotates_past_unavailable_hashes() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let _mid = f.submit_lost(&wallet).await;
	for n in 0..17u8 {
		wallet
			.remember_refresh_notification(UnlockHash::hash(&[n; 32]))
			.await
			.unwrap();
	}
	wallet
		.remember_refresh_notification(f.state.hash())
		.await
		.unwrap();
	let _ = wallet.reconcile_pending_refresh_movements().await;
	assert!(f.state.statuses.load(Ordering::SeqCst) <= 16);
	assert!(wallet.reconcile_pending_refresh_movements().await.unwrap());
	assert_eq!(wallet.pending_round_states().await.unwrap().len(), 1);
}

#[tokio::test]
async fn refresh_recovery_exit_intent_survives_handoff_write_failure_and_reopen() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let ids = wallet
		.force_exit_vtxos()
		.await
		.unwrap()
		.iter()
		.map(|v| v.id())
		.collect();
	let sql = rusqlite::Connection::open(f.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery")
		.unwrap();
	sql.execute_batch("CREATE TRIGGER fail_exit BEFORE INSERT ON bark_exit_states BEGIN SELECT RAISE(FAIL, 'injected exit write'); END;").unwrap();
	assert!(wallet.start_force_exit(ids).await.is_err());
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().metadata["keychat_refresh_exit_intent"],
		serde_json::json!(true)
	);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	sql.execute_batch("DROP TRIGGER fail_exit").unwrap();
	drop(sql);
	drop(wallet);
	let wallet = f.open().await;
	assert!(
		wallet
			.process_mailbox_message(f.message(10))
			.await
			.is_continue()
	);
	assert!(!wallet.reconcile_pending_refresh_movements().await.unwrap());
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await.len(), 1);
	let exits = wallet
		.history()
		.await
		.unwrap()
		.into_iter()
		.filter(|m| m.subsystem.name == Subsystem::EXIT.as_name())
		.collect::<Vec<_>>();
	assert_eq!(
		exits.len(),
		1,
		"exit-state write retry must reuse the original movement"
	);
	assert_eq!(
		exits[0].input_vtxos,
		wallet.history_movement(mid).await.unwrap().input_vtxos
	);
	assert!(wallet.pending_round_states().await.unwrap().is_empty());
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
}

#[tokio::test]
async fn refresh_recovery_concurrent_exit_and_recovery_cannot_both_progress() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let ids = wallet
		.force_exit_vtxos()
		.await
		.unwrap()
		.iter()
		.map(|v| v.id())
		.collect();
	wallet
		.remember_refresh_notification(f.state.hash())
		.await
		.unwrap();
	let (exit, recovered) = tokio::join!(
		wallet.start_force_exit(ids),
		wallet.reconcile_pending_refresh_movements()
	);
	let rounds = wallet.pending_round_states().await.unwrap().len();
	let exits = wallet.exit_mgr().get_exit_vtxo_ids().await.len();
	assert_eq!(rounds + exits, 1);
	assert!(exit.is_ok() || recovered.is_ok());
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
	assert_ne!(
		wallet.history_movement(mid).await.unwrap().status,
		MovementStatus::Successful
	);
}

#[tokio::test]
async fn refresh_recovery_expiry_stays_readable_offline_without_releasing_inputs() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	f.state.status_unavailable.store(true, Ordering::SeqCst);
	assert!(wallet.reconcile_pending_refresh_movements().await.is_err());
	// This fixture configures a 144-block refresh threshold.
	let facts = wallet
		.refresh_recovery_expiry_vtxos()
		.await
		.unwrap()
		.unwrap();
	assert_eq!(facts.len(), 1);
	assert!(matches!(facts[0].state, VtxoState::Locked { .. }));
	assert_eq!(facts[0].expiry_height(), 100_100.into());
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().status,
		MovementStatus::Pending
	);
}

#[tokio::test]
async fn stalled_refresh_expiry_orphan_grace_is_read_only_and_recovery_clears_it() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let movement = wallet.history_movement(mid).await.unwrap();
	let created = u64::try_from(movement.time.created_at.as_second()).unwrap();
	let grace = 6 * 60 * 60;
	wallet.chain().tip().await.unwrap();
	assert_eq!(
		wallet
			.stalled_refresh_expiry(created + grace - 1, grace)
			.await
			.unwrap(),
		None
	);
	f.state.tip.store(99_000, Ordering::SeqCst);
	wallet.chain().invalidate_tip_cache().await;
	wallet.chain().tip().await.unwrap();
	assert_eq!(
		wallet
			.stalled_refresh_expiry(created + grace, grace)
			.await
			.unwrap(),
		None,
		"old but not near expiry"
	);
	f.state.tip.store(100_000, Ordering::SeqCst);
	wallet.chain().invalidate_tip_cache().await;
	wallet.chain().tip().await.unwrap();
	let reads = f.state.statuses.load(Ordering::SeqCst);
	assert_eq!(
		wallet
			.stalled_refresh_expiry(created + grace, grace)
			.await
			.unwrap(),
		Some((100_000.into(), 100_100.into()))
	);
	assert_eq!(
		f.state.statuses.load(Ordering::SeqCst),
		reads,
		"warning never requests status"
	);
	assert_eq!(wallet.history_movement(mid).await.unwrap(), movement);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	// Eligibility still depends on the existing proof, never the grace period.
	wallet
		.inner
		.movements
		.patch_metadata(
			mid,
			&serde_json::json!({"keychat_refresh_forfeit_started": true}),
		)
		.await
		.unwrap();
	assert!(wallet
		.force_exit_preview()
		.await
		.unwrap()
		.eligible_ids
		.is_empty());
	assert!(wallet
		.stalled_refresh_expiry(created + grace, grace)
		.await
		.unwrap()
		.is_some());
	wallet
		.inner
		.movements
		.patch_metadata(
			mid,
			&serde_json::json!({"keychat_refresh_forfeit_started": false}),
		)
		.await
		.unwrap();
	wallet
		.remember_refresh_notification(f.state.hash())
		.await
		.unwrap();
	wallet.reconcile_pending_refresh_movements().await.unwrap();
	assert_eq!(
		wallet
			.stalled_refresh_expiry(created + grace, grace)
			.await
			.unwrap(),
		None
	);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stalled_refresh_expiry_requires_repeated_due_pending_and_survives_reopen() {
	let f = Fixture::new().await;
	f.state.acknowledge.store(true, Ordering::SeqCst);
	let wallet = f.open().await;
	let part = f.participation(&wallet).await;
	let stored = wallet
		.join_delegated_round_identified(
			part,
			Some(RoundMovement::Refresh),
			Some(100_050.into()),
			Some("stalled-schedule"),
		)
		.await
		.unwrap();
	let mid = stored.state().movement_id().unwrap();
	f.state.accepted.lock().as_mut().unwrap().status =
		protos::RoundParticipationStatus::RoundPartPending as i32;
	let now = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap()
		.as_secs();
	let grace = 6 * 60 * 60;
	wallet.chain().tip().await.unwrap();
	assert_eq!(
		wallet
			.stalled_refresh_expiry(now + grace, grace)
			.await
			.unwrap(),
		None,
		"future waiting"
	);
	f.state.tip.store(100_050, Ordering::SeqCst);
	wallet.chain().invalidate_tip_cache().await;
	f.state.status_unavailable.store(true, Ordering::SeqCst);
	wallet.sync_pending_rounds().await.unwrap();
	assert_eq!(
		wallet
			.stalled_refresh_expiry(now + grace, grace)
			.await
			.unwrap(),
		None,
		"transport error is no pending evidence"
	);
	f.state.status_unavailable.store(false, Ordering::SeqCst);
	wallet.sync_pending_rounds().await.unwrap();
	assert_eq!(
		wallet
			.stalled_refresh_expiry(now + grace, grace)
			.await
			.unwrap(),
		None,
		"one due pending reply is insufficient"
	);
	wallet
		.inner
		.movements
		.patch_metadata(
			mid,
			&serde_json::json!({"keychat_scheduled_due_pending_since": now - grace}),
		)
		.await
		.unwrap();
	wallet.sync_pending_rounds().await.unwrap();
	let observed_at = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap()
		.as_secs();
	assert!(wallet
		.stalled_refresh_expiry(observed_at, grace)
		.await
		.unwrap()
		.is_some());
	drop(wallet);
	let wallet = f.open().await;
	wallet.chain().tip().await.unwrap();
	assert!(wallet
		.stalled_refresh_expiry(observed_at, grace)
		.await
		.unwrap()
		.is_some());
	assert_eq!(
		wallet.spendable_vtxos().await.unwrap().len(),
		1,
		"diagnostic cannot create a payment lock"
	);
	assert!(!wallet
		.force_exit_preview()
		.await
		.unwrap()
		.eligible_ids
		.is_empty());
	f.state.accepted.lock().as_mut().unwrap().status =
		protos::RoundParticipationStatus::RoundPartIssued as i32;
	wallet.sync_pending_rounds().await.unwrap();
	assert_eq!(
		wallet
			.stalled_refresh_expiry(observed_at, grace)
			.await
			.unwrap(),
		None,
		"healthy original progress clears warning"
	);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stalled_refresh_expiry_scheduled_orphan_is_quiet_before_its_target() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let part = f.participation(&wallet).await;
	assert!(wallet
		.join_delegated_round_identified(
			part,
			Some(RoundMovement::Refresh),
			Some(100_050.into()),
			Some("lost-future-schedule")
		)
		.await
		.is_err());
	let movement = wallet.history().await.unwrap().pop().unwrap();
	let grace = 6 * 60 * 60;
	let now = u64::try_from(movement.time.created_at.as_second()).unwrap() + grace;
	wallet.chain().tip().await.unwrap();
	assert_eq!(
		wallet.stalled_refresh_expiry(now, grace).await.unwrap(),
		None
	);
	f.state.tip.store(100_050, Ordering::SeqCst);
	wallet.chain().invalidate_tip_cache().await;
	wallet.chain().tip().await.unwrap();
	assert!(wallet
		.stalled_refresh_expiry(now, grace)
		.await
		.unwrap()
		.is_some());
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refresh_recovery_forfeit_boundary_commits_before_rpc_poll_and_never_resets() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let sql = rusqlite::Connection::open(f.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery")
		.unwrap();
	sql.execute_batch("CREATE TRIGGER fail_forfeit BEFORE UPDATE ON bark_movements BEGIN SELECT RAISE(FAIL, 'injected forfeit checkpoint'); END;").unwrap();
	let polled = AtomicBool::new(false);
	assert!(
		checkpointed_hark_forfeit_response(&wallet, Some(mid), async {
			polled.store(true, Ordering::SeqCst);
			Ok::<_, anyhow::Error>(())
		})
		.await
		.is_err()
	);
	assert!(!polled.load(Ordering::SeqCst));
	sql.execute_batch("DROP TRIGGER fail_forfeit").unwrap();
	drop(sql);
	checkpointed_hark_forfeit_response(&wallet, Some(mid), async {
		assert_eq!(
			f.db().get_movement_by_id(mid).await.unwrap().metadata["keychat_refresh_forfeit_started"],
			serde_json::json!(true)
		);
		Ok::<_, anyhow::Error>(())
	})
	.await
	.unwrap();
	let part: RoundParticipation = serde_json::from_value(
		wallet.history_movement(mid).await.unwrap().metadata["delegated_participation"].clone(),
	)
	.unwrap();
	assert!(
		wallet
			.join_delegated_round_identified(
				part,
				Some(RoundMovement::Refresh),
				None,
				Some("test-original")
			)
			.await
			.is_err()
	);
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().metadata["keychat_refresh_forfeit_started"],
		serde_json::json!(true)
	);
	drop(wallet);
	let wallet = f.open().await;
	assert!(wallet.force_exit_vtxos().await.unwrap().is_empty());
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
}

#[tokio::test]
async fn refresh_recovery_initial_record_failure_leaves_no_partial_movement() {
	for automatic in [false, true] {
		let f = Fixture::new().await;
		let wallet = f.open().await;
		let part = f.participation(&wallet).await;
		let sql = rusqlite::Connection::open(f.dir.path().join("wallet.db")).unwrap();
		sql.pragma_update(None, "key", "disposable-refresh-recovery").unwrap();
		sql.execute_batch("CREATE TRIGGER fail_initial_terms BEFORE UPDATE ON bark_movements BEGIN SELECT RAISE(FAIL, 'injected initial checkpoint'); END;").unwrap();
		assert!(wallet.join_delegated_round_identified(
			part, Some(RoundMovement::Refresh), None,
			automatic.then_some("initial-checkpoint"),
		).await.is_err());
		assert!(wallet.history().await.unwrap().is_empty());
		assert_eq!(f.state.submits.load(Ordering::SeqCst), 0);
		drop(sql);
		drop(wallet);
		let wallet = f.open().await;
		assert!(wallet.history().await.unwrap().is_empty());
		assert!(!wallet.reconcile_pending_refresh_movements().await.unwrap());
		assert_eq!(wallet.spendable_vtxos().await.unwrap().len(), 1);
	}
}

#[tokio::test]
async fn refresh_recovery_canceled_before_submission_reopens_and_releases_only_original_inputs() {
	for automatic in [false, true] {
		for locked in [false, true] {
			let f = Fixture::new().await;
			let wallet = f.open().await;
			let part = f.participation(&wallet).await;
			let ids = part.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
			let healthy = f.participation(&wallet).await.inputs[0].id();
			let scheduled_height = automatic.then_some(100_050.into());
			f.state.hold_registration.store(true, Ordering::SeqCst);
			{
				let submit = wallet.join_delegated_round_identified(
					part.clone(), Some(RoundMovement::Refresh), scheduled_height,
					automatic.then_some("interrupted-original"),
				);
				tokio::pin!(submit);
				tokio::select! {
					result = &mut submit => panic!("unexpected submission completion: {}", result.is_ok()),
					_ = f.state.registration_entered.notified() => {},
					_ = tokio::time::sleep(Duration::from_secs(5)) => panic!("input registration not reached"),
				}
				// Cancel the actual submission at a pre-submission network await.
			}
			let original = wallet.history().await.unwrap().pop().unwrap();
			let mid = original.id;
			assert_eq!(original.status, MovementStatus::Pending);
			assert_eq!(original.input_vtxos, ids);
			assert_eq!(original.metadata.contains_key("keychat_refresh_operation"), automatic);
			assert_eq!(original.metadata["keychat_scheduled_refresh"], automatic);
			assert_eq!(original.metadata.get("keychat_refresh_rpc_started"), Some(&serde_json::json!(false)));
			assert_eq!(original.metadata["delegated_participation"], serde_json::to_value(&part).unwrap());
			assert_eq!(original.metadata["scheduled_height"], serde_json::to_value(scheduled_height).unwrap());
			if locked {
				// Also exercise the durable post-lock/pre-RPC crash checkpoint.
				wallet.lock_vtxos(&ids, Some(mid.into())).await.unwrap();
			}
			drop(wallet);
			let wallet = f.open().await;
			assert_eq!(wallet.history_movement(mid).await.unwrap().metadata, original.metadata);
			assert!(!wallet.reconcile_pending_refresh_movements().await.unwrap());
			assert_eq!(wallet.history_movement(mid).await.unwrap().status, MovementStatus::Failed);
			let available = wallet.spendable_vtxos().await.unwrap().iter().map(|v| v.id()).collect::<HashSet<_>>();
			assert_eq!(available, ids.iter().copied().chain([healthy]).collect());
			assert!(wallet.pending_round_states().await.unwrap().is_empty());
			assert!(!wallet.reconcile_pending_refresh_movements().await.unwrap());
			assert_eq!(wallet.history().await.unwrap().len(), 1);
			assert_eq!(f.state.submits.load(Ordering::SeqCst), 0);
			assert_eq!(f.state.statuses.load(Ordering::SeqCst), 0);
			let preview = wallet.force_exit_preview().await.unwrap();
			assert!(preview.eligible_ids.contains(&healthy));
			let reviewed = preview.eligible_ids.into_iter().collect::<HashSet<_>>();
			wallet.start_force_exit(reviewed.iter().copied().collect()).await.unwrap();
			assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await.into_iter().collect::<HashSet<_>>(), reviewed);
		}
	}
}

#[tokio::test]
async fn refresh_recovery_reconcile_cannot_fail_movement_while_original_sender_prepares() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	f.state.hold_registration.store(true, Ordering::SeqCst);
	let reconcile = async {
		f.state.registration_entered.notified().await;
		let recovery = wallet.reconcile_pending_refresh_movements();
		tokio::pin!(recovery);
		tokio::select! {
			result = &mut recovery => panic!("reconciliation crossed sender admission: {result:?}"),
			_ = tokio::time::sleep(Duration::from_millis(50)) => {},
		}
		f.state.registration_release.notify_one();
		assert!(recovery.await.is_err());
	};
	let (mid, ()) = tokio::join!(f.submit_lost(&wallet), reconcile);
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().status,
		MovementStatus::Pending
	);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
}

#[tokio::test]
async fn refresh_recovery_canceled_exit_can_restart_with_one_new_pending_movement() {
	let f = Fixture::new().await;
	let mut wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let ids = wallet.history_movement(mid).await.unwrap().input_vtxos;
	for attempt in 0..3 {
		let preview = wallet.force_exit_preview().await.unwrap();
		assert_eq!(preview.eligible_ids, ids);
		wallet.start_force_exit(ids.clone()).await.unwrap();
		assert_eq!(
			wallet.round_spendable_balance().await.unwrap().pending,
			Amount::ZERO,
			"registered exits must not also count as pending refresh"
		);
		let local = wallet.local_round_spendable_balance().await.unwrap();
		assert_eq!(local.pending, Amount::ZERO);
		assert!(local.vtxos.iter().all(|vtxo| !ids.contains(&vtxo.id())));
		let exits = wallet
			.history()
			.await
			.unwrap()
			.into_iter()
			.filter(|m| m.subsystem.name == Subsystem::EXIT.as_name())
			.collect::<Vec<_>>();
		assert_eq!(exits.len(), attempt + 1);
		assert_eq!(
			exits
				.iter()
				.filter(|m| m.status == MovementStatus::Pending)
				.count(),
			1
		);
		wallet.exit_mgr().cancel_exit(ids[0]).await.unwrap();
		assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());
		assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
		let balance = wallet.round_spendable_balance().await.unwrap();
		assert_eq!(balance.pending, Amount::from_sat(19_000));
		assert!(balance.recovery_required && balance.active);
		let local = wallet.local_round_spendable_balance().await.unwrap();
		assert_eq!(local.pending, balance.pending);
		assert_eq!(local.vtxos, balance.vtxos);
		assert_eq!(local.active, balance.active);
		assert_eq!(local.recovery_required, balance.recovery_required);
		assert!(wallet.reconcile_pending_refresh_movements().await.is_err());
		assert!(
			wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty(),
			"cancellation must not automatically restart exit"
		);
		drop(wallet);
		wallet = f.open().await;
	}
}

#[tokio::test]
async fn refresh_recovery_completed_exit_history_does_not_block_new_funds_exit() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let old_ids = wallet.history_movement(mid).await.unwrap().input_vtxos;
	wallet.start_force_exit(old_ids.clone()).await.unwrap();
	// A disposable persistence fixture represents completed exit consumption.
	wallet.mark_vtxos_as_spent(&old_ids).await.unwrap();
	let exit_id = wallet
		.history()
		.await
		.unwrap()
		.into_iter()
		.find(|m| m.subsystem.name == Subsystem::EXIT.as_name())
		.unwrap()
		.id;
	wallet
		.inner
		.movements
		.finish_movement(exit_id, MovementStatus::Successful)
		.await
		.unwrap();
	let sql = rusqlite::Connection::open(f.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery")
		.unwrap();
	sql.execute_batch("DELETE FROM bark_exit_states").unwrap();
	drop(sql);
	drop(wallet);
	let wallet = f.open().await;
	let (user, _) = wallet.derive_store_next_keypair().await.unwrap();
	let (_, fresh) = ark::test_util::dummy::DummyTestVtxoSpec {
		amount: Amount::from_sat(10_000),
		fee: Amount::from_sat(1_000),
		user_keypair: user,
		server_keypair: f.state.server,
		..Default::default()
	}
	.build();
	wallet
		.store_spendable_vtxos(&[fresh.clone()])
		.await
		.unwrap();
	let preview = wallet.force_exit_preview().await.unwrap();
	assert_eq!(preview.eligible_ids, vec![fresh.id()]);
	wallet.start_force_exit(preview.eligible_ids).await.unwrap();
	assert_eq!(
		wallet.exit_mgr().get_exit_vtxo_ids().await,
		vec![fresh.id()]
	);
}

#[tokio::test]
async fn refresh_recovery_delegated_rejected_attempt_can_retry_reduced_inputs_on_same_movement() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let first = f.participation(&wallet).await;
	let second = f.participation(&wallet).await;
	let mut combined = first.clone();
	combined.inputs.extend(second.inputs.clone());
	combined.outputs.extend(second.outputs.clone());
	let mut movement = wallet
		.inner
		.movements
		.new_guarded_movement_with_update(
			Subsystem::ROUND,
			RoundMovement::Refresh.to_string(),
			OnDropStatus::Failed,
			combined.to_movement_update().unwrap(),
		)
		.await
		.unwrap();
	let mid = movement.id();
	let _guard = wallet.refresh_recovery_lock().await.unwrap();
	movement.stop();
	f.state.reject_next_submission.store(true, Ordering::SeqCst);
	let error = wallet
		.join_delegated_round_inner_locked(combined, mid, None)
		.await
		.err()
		.unwrap();
	assert_eq!(
		crate::utils::rejected_vtxos_from_error(&error),
		vec![first.inputs[0].id()]
	);
	let rejected = wallet.history_movement(mid).await.unwrap();
	assert_eq!(
		rejected.metadata["keychat_refresh_rpc_started"],
		serde_json::json!(true)
	);
	assert_eq!(
		rejected.metadata["refresh_submission_rejected"],
		serde_json::json!(true)
	);
	wallet
		.inner
		.movements
		.update_movement(
			mid,
			second
				.to_movement_update()
				.unwrap()
				.replace_consumed_vtxos(&second.inputs),
		)
		.await
		.unwrap();
	let error = wallet
		.join_delegated_round_inner_locked(second.clone(), mid, None)
		.await
		.err()
		.unwrap();
	assert!(
		error
			.downcast_ref::<crate::RefreshSubmissionRecoveryRequired>()
			.is_some()
	);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 2);
	assert_eq!(wallet.history().await.unwrap().len(), 1);
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().input_vtxos,
		vec![second.inputs[0].id()]
	);
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().status,
		MovementStatus::Pending
	);
}

#[tokio::test]
async fn bark_native_future_schedule_survives_reopen_without_movement_or_input_lock() {
	let f = Fixture::new().await;
	f.state.acknowledge.store(true, Ordering::SeqCst);
	let wallet = f.open_with_policies(false, true).await;
	let part = f.participation(&wallet).await;
	let input = part.inputs[0].id();
	let round = wallet.join_delegated_round(part, None, Some(100_050.into())).await.unwrap();
	let id = round.id();
	drop(wallet);

	let wallet = f.open_with_policies(false, true).await;
	let rounds = wallet.pending_round_states().await.unwrap();
	assert_eq!(rounds.len(), 1);
	assert_eq!(rounds[0].id(), id);
	assert_eq!(rounds[0].state().scheduled_height(), Some(100_050.into()));
	assert_eq!(rounds[0].state().movement_id(), None);
	assert_eq!(wallet.spendable_vtxos().await.unwrap()[0].id(), input);
	assert!(wallet.history().await.unwrap().is_empty());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn scheduled_issued_with_different_inputs_stays_pending_without_forfeits() {
	let f = Fixture::new().await;
	f.state.acknowledge.store(true, Ordering::SeqCst);
	let wallet = f.open().await;
	let part = f.participation(&wallet).await;
	let input = part.inputs[0].id();
	let round = wallet.join_delegated_round_identified(
		part, Some(RoundMovement::Refresh), Some(100_050.into()), Some("different-inputs"),
	).await.unwrap();
	let mid = round.state().movement_id().unwrap();
	wallet.inner.movements.patch_metadata(mid, &serde_json::json!({
		"keychat_scheduled_next_check": 0,
	})).await.unwrap();
	f.state.wrong_inputs.store(true, Ordering::SeqCst);
	let mut locked = wallet.lock_wait_round_state(round.id()).await.unwrap().unwrap();
	let error = locked.sync(&wallet).await.unwrap_err();
	assert!(format!("{error:#}").contains("different delegated round inputs"));
	assert!(!locked.state().sent_forfeit_sigs);
	assert_eq!(wallet.history_movement(mid).await.unwrap().status, MovementStatus::Pending);
	assert_eq!(wallet.get_vtxo_by_id(input).await.unwrap().state, VtxoState::Spendable);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn disabled_background_refresh_never_submits_or_queries_a_schedule() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let part = f.participation(&wallet).await;
	let input = part.inputs[0].id();
	assert!(!wallet.config().daemon_auto_refresh);
	// A flush would need the transport, so these calls must return even when
	// neither the chain source nor Ark server can be reached.
	for task in &f.tasks {
		task.abort();
	}
	assert!(wallet.flush_refresh_schedule_if_due().await.unwrap().is_none());
	assert!(wallet.flush_refresh_schedule_and_maintain_if_due().await.unwrap().is_none());
	assert!(wallet.flush_refresh_schedule().await.unwrap().submitted.is_empty());
	assert!(wallet.shutdown_refresh_manager().await.unwrap().submitted.is_empty());
	assert!(wallet.request_delegated_refresh(Vec::new(), None).await.unwrap().is_empty());
	assert_eq!(wallet.interactive_refresh_set(vec![input]).await.unwrap(), vec![input]);
	assert!(wallet.pending_round_states().await.unwrap().is_empty());
	assert!(wallet.history().await.unwrap().is_empty());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 0);
	assert_eq!(f.state.statuses.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn scheduled_waiting_transport_reopens_quietly_and_consumed_inputs_invalidate_without_resubmit() {
	for all in [false, true] {
		let f = Fixture::new().await;
		f.state.acknowledge.store(true, Ordering::SeqCst);
		let wallet = f.open().await;
		let mut part = f.participation(&wallet).await;
		let extra = f.participation(&wallet).await;
		part.outputs[0].amount += extra.inputs[0].amount();
		part.inputs.extend(extra.inputs);
		let ids = part.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
		let total = part.inputs.iter().map(|v| v.amount()).sum::<Amount>();
		let stored = wallet.join_delegated_round_identified(part, Some(RoundMovement::Refresh), Some(100_050.into()), Some("scheduled-test"),
			).await.unwrap();
		let mid = stored.state().movement_id().unwrap();
		f.state.accepted.lock().as_mut().unwrap().status = protos::RoundParticipationStatus::RoundPartPending as i32;
		assert!(stored.state().is_scheduled_waiting());
		assert!(!wallet.reconcile_pending_refresh_movements().await.unwrap());
		assert_eq!(wallet.spendable_vtxos().await.unwrap().iter().map(|v| v.amount()).sum::<Amount>(), total);
		assert_eq!(wallet.round_spendable_balance().await.unwrap().pending, Amount::ZERO);
		drop(wallet);
		let wallet = f.open().await;
		wallet.sync_pending_rounds().await.unwrap();
		assert_eq!(f.state.statuses.load(Ordering::SeqCst), 0, "future waiting must not poll on each sync");
		let consumed = if all { ids.clone() } else { vec![ids[0]] };
		f.state.spent_inputs.lock().extend(consumed.iter().copied());
		wallet.mark_vtxos_as_spent(&consumed).await.unwrap();
		wallet.sync_pending_rounds().await.unwrap();
		assert!(wallet.pending_round_states().await.unwrap().is_empty());
		let m = wallet.history_movement(mid).await.unwrap();
		assert_eq!(m.metadata["keychat_scheduled_refresh_invalidated"], true);
		assert_eq!(m.status, MovementStatus::Failed);
		assert_eq!(wallet.spendable_vtxos().await.unwrap().len(), if all { 0 } else { 1 });
		assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn scheduled_issued_without_verified_funding_revokes_waiting_without_stealing_payment_lock() {
	let f = Fixture::new().await;
	f.state.acknowledge.store(true, Ordering::SeqCst);
	let wallet = f.open().await;
	let part = f.participation(&wallet).await;
	let input = part.inputs[0].id();
	let stored = wallet.join_delegated_round_identified(part, Some(RoundMovement::Refresh), Some(100_050.into()), Some("scheduled-uncertain"),
		).await.unwrap();
	let mid = stored.state().movement_id().unwrap();
	f.state.accepted.lock().as_mut().unwrap().round_funding_tx = Some(vec![0]);
	wallet.inner.movements.patch_metadata(mid, &serde_json::json!({"keychat_scheduled_next_check": 0})).await.unwrap();
	let payment = crate::vtxo::VtxoLockHolder::Action { id: "payment-owns-input".into(),
	};
	wallet.inner.db.update_vtxo_states_checked(&[input], crate::vtxo::VtxoState::Locked { holder: Some(payment.clone()),
			}, &[crate::vtxo::VtxoStateKind::Spendable],
		).await.unwrap();
	wallet.sync_pending_rounds().await.unwrap();
	assert!(!wallet.pending_round_states().await.unwrap()[0].state().is_scheduled_waiting());
	assert_eq!(wallet.get_vtxo_by_id(input).await.unwrap().state, crate::vtxo::VtxoState::Locked { holder: Some(payment) });
	let balance = wallet.round_spendable_balance().await.unwrap();
	assert!(balance.active && balance.vtxos.is_empty());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn scheduled_response_loss_keeps_original_submission_locked() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let part = f.participation(&wallet).await;
	assert!(wallet.join_delegated_round_identified(part, Some(RoundMovement::Refresh), Some(100_050.into()), Some("scheduled-lost")).await.is_err());
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert!(wallet.pending_round_states().await.unwrap().is_empty());
	assert!(wallet.round_spendable_balance().await.unwrap().recovery_required);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn scheduled_waiting_force_exit_handoff_prevents_late_refresh_recovery() {
	let f = Fixture::new().await;
	f.state.acknowledge.store(true, Ordering::SeqCst);
	let wallet = f.open().await;
	let part = f.participation(&wallet).await;
	let ids = part.inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
	let stored = wallet.join_delegated_round_identified(part, Some(RoundMovement::Refresh), Some(100_050.into()), Some("scheduled-exit"),
		).await.unwrap();
	let mid = stored.state().movement_id().unwrap();
	assert_eq!(wallet.force_exit_preview().await.unwrap().eligible_ids, ids);
	wallet.start_force_exit(ids.clone()).await.unwrap();
	assert!(wallet.pending_round_states().await.unwrap().is_empty());
	let m = wallet.history_movement(mid).await.unwrap();
	assert_eq!(m.metadata["keychat_refresh_exit_intent"], true);
	assert_eq!(m.status, MovementStatus::Canceled);
	assert!(!m.metadata.contains_key("delegated_round_state"));
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	let _ = wallet.process_mailbox_message(f.message(1)).await;
	let _ = wallet.reconcile_pending_refresh_movements().await;
	assert!(wallet.pending_round_states().await.unwrap().is_empty());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn scheduled_accepted_checkpoint_write_failure_keeps_lock_until_atomic_reopen_recovery() {
	for fail_release in [false, true] {
		let f = Fixture::new().await;
		f.state.acknowledge.store(true, Ordering::SeqCst);
		let wallet = f.open().await;
		let part = f.participation(&wallet).await;
		let total = part.inputs.iter().map(|v| v.amount()).sum::<Amount>();
		let sql = rusqlite::Connection::open(f.dir.path().join("wallet.db")).unwrap();
		sql.pragma_update(None, "key", "disposable-refresh-recovery").unwrap();
		if fail_release {
			sql.execute_batch(&format!("CREATE TRIGGER fail_scheduled BEFORE INSERT ON bark_vtxo_state WHEN NEW.state_kind = '{}' BEGIN SELECT RAISE(FAIL, 'injected release failure'); END;", crate::vtxo::VtxoStateKind::Spendable.as_str())).unwrap();
		} else {
			sql.execute_batch("CREATE TRIGGER fail_scheduled BEFORE INSERT ON bark_round_state BEGIN SELECT RAISE(FAIL, 'injected checkpoint failure'); END;").unwrap();
		}
		assert!(wallet.join_delegated_round_identified(part, Some(RoundMovement::Refresh), Some(100_050.into()), Some("scheduled-checkpoint-failure")).await.is_err());
		assert!(wallet.pending_round_states().await.unwrap().is_empty());
		assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
		assert!(wallet.round_spendable_balance().await.unwrap().recovery_required);
		sql.execute_batch("DROP TRIGGER fail_scheduled").unwrap();
		drop(sql);
		drop(wallet);
		let wallet = f.open().await;
		assert!(!wallet.reconcile_pending_refresh_movements().await.unwrap());
		assert_eq!(wallet.spendable_vtxos().await.unwrap().iter().map(|v| v.amount()).sum::<Amount>(), total);
		assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
		wallet.cancel_all_pending_rounds().await.unwrap();
		assert_eq!(wallet.pending_round_states().await.unwrap().len(), 1, "rebuild retains the accepted remote association");
	}
}

#[tokio::test]
async fn scheduled_unknown_round_status_revokes_waiting_before_decoding() {
	let f = Fixture::new().await;
	f.state.acknowledge.store(true, Ordering::SeqCst);
	let wallet = f.open().await;
	let part = f.participation(&wallet).await;
	let stored = wallet.join_delegated_round_identified(part, Some(RoundMovement::Refresh), Some(100_050.into()), Some("scheduled-bad-status"),
		).await.unwrap();
	let mid = stored.state().movement_id().unwrap();
	f.state.accepted.lock().as_mut().unwrap().status = i32::MAX;
	wallet.inner.movements.patch_metadata(mid, &serde_json::json!({"keychat_scheduled_next_check": 0})).await.unwrap();
	wallet.sync_pending_rounds().await.unwrap();
	assert!(!wallet.pending_round_states().await.unwrap()[0].state().is_scheduled_waiting());
	let balance = wallet.round_spendable_balance().await.unwrap();
	assert!(balance.active && balance.vtxos.is_empty());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn scheduled_force_exit_reviews_only_remaining_inputs_without_remote_sync() {
	for omitted_kind in 0..3 {
		let f = Fixture::new().await;
		f.state.acknowledge.store(true, Ordering::SeqCst);
		let wallet = f.open().await;
		let mut part = f.participation(&wallet).await;
		let reviewed = part.inputs[0].id();
		let omitted = if omitted_kind == 2 {
			let (user, _) = wallet.derive_store_next_keypair().await.unwrap();
			let (_, dust) = ark::test_util::dummy::DummyTestVtxoSpec {
				amount: Amount::from_sat(1100), fee: Amount::from_sat(1000),
				user_keypair: user, server_keypair: f.state.server,
				expiry_height: 100_100.into(), exit_delta: 24.into(),
			}.build();
			assert!(dust.check_standard().is_err());
			wallet.store_spendable_vtxos(&[dust.clone()]).await.unwrap();
			dust
		} else {
			f.participation(&wallet).await.inputs.remove(0)
		};
		part.outputs[0].amount += omitted.amount();
		part.inputs.push(omitted.clone());
		let stored = wallet.join_delegated_round_identified(part, Some(RoundMovement::Refresh), Some(100_050.into()), Some("scheduled-partial-exit"),
			).await.unwrap();
		let mid = stored.state().movement_id().unwrap();
		let original_state = match omitted_kind {
			0 => crate::vtxo::VtxoState::Spent,
			1 => crate::vtxo::VtxoState::Locked { holder: Some(crate::vtxo::VtxoLockHolder::Action { id: "other-payment".into(),
				}),
			},
			_ => crate::vtxo::VtxoState::Spendable,
		};
		if omitted_kind != 2 {
			wallet.inner.db.update_vtxo_states_checked(&[omitted.id()], original_state.clone(), &[crate::vtxo::VtxoStateKind::Spendable],
				).await.unwrap();
		}
		f.state.status_unavailable.store(true, Ordering::SeqCst);
		let preview = wallet.force_exit_preview().await.unwrap();
		assert_eq!(preview.eligible_ids, vec![reviewed]);
		wallet.start_force_exit(preview.eligible_ids).await.unwrap();
		assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await, vec![reviewed]);
		assert_eq!(wallet.get_vtxo_by_id(omitted.id()).await.unwrap().state, original_state);
		let m = wallet.history_movement(mid).await.unwrap();
		assert_eq!(m.input_vtxos, vec![reviewed]);
		let original: RoundParticipation = serde_json::from_value(m.metadata["delegated_participation"].clone()).unwrap();
		assert_eq!(original.inputs.len(), 2, "retain original accepted terms");
		let exit = exit_participation(&m).unwrap();
		assert_eq!(exit.inputs.iter().map(|v| v.id()).collect::<Vec<_>>(), vec![reviewed]);
		assert!(wallet.pending_round_states().await.unwrap().is_empty());
		assert_eq!(f.state.statuses.load(Ordering::SeqCst), 0, "exit must not need remote round synchronization");
	}
}

#[tokio::test]
async fn upgrade_070_lost_rpc_store_resumes_original_without_submission() {
	use prost::Message;
	let f = Fixture::new().await;
	std::fs::write(f.dir.path().join("wallet.db"), include_bytes!("../../../tests/fixtures/bark-0.7.0/lost-refresh.sqlite"),
	).unwrap();
	*f.state.accepted.lock() = Some(protos::RoundParticipationStatusResponse::decode(
		include_bytes!("../../../tests/fixtures/bark-0.7.0/lost-refresh-response.proto").as_slice(),
		).unwrap(),
	);
	f.state.status_unavailable.store(true, Ordering::SeqCst);
	let wallet = f.open().await;
	let history = wallet.history().await.unwrap();
	assert_eq!(history.len(), 1);
	let mid = history[0].id;
	assert_eq!(history[0].offchain_fee.to_sat(), 5);
	let input_ids = history[0].input_vtxos.clone();
	assert!(wallet.reconcile_pending_refresh_movements().await.is_err());
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	drop(wallet);
	f.state.status_unavailable.store(false, Ordering::SeqCst);
	f.state.messages.lock().push(f.message(1));
	let wallet = f.open().await;
	assert!(wallet.reconcile_pending_refresh_movements().await.unwrap());
	let rounds = wallet.pending_round_states().await.unwrap();
	assert_eq!(rounds.len(), 1);
	assert_eq!(rounds[0].state().movement_id(), Some(mid));
	assert_eq!(rounds[0].state().participation.inputs.iter().map(|v| v.id()).collect::<Vec<_>>(), input_ids);
	assert_eq!(wallet.history_movement(mid).await.unwrap().offchain_fee.to_sat(), 5);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn upgrade_approved_manual_and_automatic_rounds_never_shrink_or_redelegate() {
	for operation in [None, Some("automatic-upgrade-guard")] {
		let f = Fixture::new().await;
		f.state.acknowledge.store(true, Ordering::SeqCst);
		let wallet = f.open().await;
		let part = f.participation(&wallet).await;
		let input = part.inputs[0].id();
		let stored = wallet.join_delegated_round_identified(part, Some(RoundMovement::Refresh), None, operation).await.unwrap();
		let mut round = stored.state().clone();
		let mid = round.movement_id().unwrap();
		let terms = serde_json::to_value(&round.participation).unwrap();
		assert!(round.try_shrink_participation(&wallet, &[]).await.unwrap().is_some());
		assert!(round.try_shrink_participation(&wallet, &[input]).await.is_err());
		round.flow = RoundFlowState::Redelegating { scheduled_height: None,
		};
		let bytes = rmp_serde::to_vec(&crate::persist::models::SerdeRoundState::from(&round)).unwrap();
		let decoded: crate::persist::models::SerdeRoundState = rmp_serde::from_slice(&bytes).unwrap();
		let reopened = RoundState::from(decoded);
		let mut original = wallet.lock_wait_round_state(stored.id()).await.unwrap().unwrap();
		*original.state_mut() = reopened;
		wallet.inner.db.update_round_state(&original).await.unwrap();
		let error = original.sync(&wallet).await.unwrap_err();
		assert!(error.to_string().contains("original authorization owner"));
		assert_eq!(serde_json::to_value(&original.state().participation).unwrap(), terms);
		assert_eq!(wallet.get_vtxo_by_id(input).await.unwrap().state,
			crate::vtxo::VtxoState::Locked { holder: Some(mid.into()) });
		assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn upgrade_070_unary_recovery_restores_owned_mailbox_vtxo_and_preserves_errors() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let (user, _) = wallet.derive_store_next_keypair().await.unwrap();
	let (funding, input) = ark::test_util::dummy::DummyTestVtxoSpec {
		amount: Amount::from_sat(20_000), fee: Amount::from_sat(1_000),
		user_keypair: user, server_keypair: f.state.server,
		expiry_height: 100_100.into(), exit_delta: 24.into(),
	}.build();
	f.state.recovery_vtxos.lock().insert(input.id(), input.serialize());
	f.state.chain_txs.lock().insert(format!("/tx/{}/raw", funding.compute_txid()), bitcoin::consensus::serialize(&funding),
	);
	f.state.messages.lock().push(protos::mailbox_server::MailboxMessage {
		checkpoint: 1, message: Some(protos::mailbox_server::mailbox_message::Message::RecoveryVtxoIds(
			protos::mailbox_server::RecoveryVtxoIdsMessage { vtxo_ids: vec![input.id().to_bytes().to_vec()],
					},
				),
			),
	});
	wallet.validate_vtxo(&input).await.unwrap();
	f.state.status_unavailable.store(true, Ordering::SeqCst);
	let report = wallet.recover_from_seed().await.unwrap();
	assert!(!report.is_complete(), "{report:?}");
	assert!(report.failed().contains(input.id()));
	assert_eq!(wallet.get_vtxo_by_id(input.id()).await.unwrap().state,
		VtxoState::Locked { holder: Some(crate::actions::recovery::recovery_lock_holder()) });
	assert_eq!(f.state.unary_fetches.load(Ordering::SeqCst), 1);
	drop(wallet);

	// Reopen with the status RPC restored and no mailbox message to replay.
	// The encrypted checkpoint and staged body must be enough.
	f.state.messages.lock().clear();
	f.state.status_unavailable.store(false, Ordering::SeqCst);
	let wallet = f.open().await;
	assert!(wallet.pending_recovery().await.unwrap().is_some());
	wallet.sync_pending_recovery().await.unwrap();
	assert!(wallet.pending_recovery().await.unwrap().is_none());
	let recovered = wallet.get_vtxo_by_id(input.id()).await.unwrap();
	assert_eq!(recovered.amount(), input.amount());
	assert_eq!(recovered.state, VtxoState::Spendable);
	assert_eq!(f.state.unary_fetches.load(Ordering::SeqCst), 1);

	// An unavailable batch is not protocol absence and must not call unary APIs.
	f.state.batch_unavailable.store(true, Ordering::SeqCst);
	let (fetched, missing, answered) = wallet.fetch_vtxos(&[input.id()]).await.unwrap();
	assert!(fetched.is_empty() && missing.is_empty());
	assert!(answered.is_empty());
	let (states, answered) = wallet.fetch_vtxo_spend_states(&[(input.id(), &user)]).await.unwrap();
	assert!(states.is_empty() && answered.is_empty());
	assert_eq!(f.state.unary_fetches.load(Ordering::SeqCst), 1);
	f.state.batch_unavailable.store(false, Ordering::SeqCst);
	*f.state.spend_state_override.lock() = Some(i32::MAX);
	let (states, answered) = wallet.fetch_vtxo_spend_states(&[(input.id(), &user)]).await.unwrap();
	assert!(states.is_empty());
	assert_eq!(answered, HashSet::from([input.id()]));
	// Unimplemented fallback validates the unary response id, not its position.
	let other = ark::test_util::VTXO_VECTORS.board_vtxo.clone();
	f.state.recovery_vtxos.lock().insert(input.id(), other.serialize());
	let (fetched, missing, answered) = wallet.fetch_vtxos(&[input.id()]).await.unwrap();
	assert!(fetched.is_empty() && missing.is_empty());
	assert_eq!(answered, HashSet::from([input.id()]));
}

#[tokio::test]
async fn upgrade_funding_estimator_deduplicates_parents_without_inventing_readiness() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let participation = f.participation(&wallet).await;
	let id = participation.inputs[0].id();
	let fee_rate = Some(bitcoin::FeeRate::BROADCAST_MIN);
	let single = wallet.estimate_emergency_exit_fee_with_funding(&[id], fee_rate, None).await.unwrap();
	let duplicate = wallet.estimate_emergency_exit_fee_with_funding(&[id, id], fee_rate, None).await.unwrap();
	assert_eq!(single, duplicate, "one parent and claim are priced exactly once");
	assert_eq!(single.txs_to_broadcast, participation.inputs[0].transactions().count());
	assert!(!single.fundable, "an absent fee wallet cannot authorize a nonempty CPFP walk");
	assert!(single.exit_broadcast_fee > Amount::ZERO);
	let deterministic = wallet.estimate_emergency_exit_fee(&[id], fee_rate, None, Some(1.0)).await.unwrap();
	assert_eq!(single.exit_broadcast_fee, deterministic.exit_broadcast_fee);
	assert_eq!(single.claim_fee, deterministic.claim_fee);
	assert_eq!(single.total(), single.exit_broadcast_fee + single.claim_fee);
}

#[tokio::test]
async fn upgrade_070_pending_lightning_reopen_keeps_original_terms_without_new_send() {
	use crate::actions::{DriveMode, WalletActionCheckpoint};
	let f = Fixture::new().await;
	f.state.tip.store(0, Ordering::SeqCst);
	let original: WalletActionCheckpoint = serde_json::from_str(include_str!("../../../tests/fixtures/bark-0.7.0/lightning.json")).unwrap();
	f.db().upsert_wallet_action_checkpoint(&original.id(), &original).await.unwrap();
	for _ in 0..2 {
		let wallet = f.open().await;
		let send = wallet.inner.db.get_wallet_action_checkpoint(&original.id()).await.unwrap().unwrap().into_lightning_send().unwrap();
		wallet.drive_lightning_send(send.invoice.payment_hash(), DriveMode::UntilParkOrDone, false)
			.await.unwrap();
		let persisted = wallet.inner.db.get_wallet_action_checkpoint(&original.id()).await.unwrap().unwrap();
		assert_eq!(persisted, original, "an unavailable status cannot replace payment terms or identity");
		assert_eq!(f.state.submits.load(Ordering::SeqCst), 0);
	}
}

async fn epoch_recovery_wallet(
	f: &Fixture,
	name: &str,
	pin: bitcoin::secp256k1::PublicKey,
) -> (Wallet, Arc<SqliteClient>) {
	epoch_recovery_wallet_with_guard(f, name, pin, None).await
}
async fn epoch_recovery_wallet_with_guard(
	f: &Fixture,
	name: &str,
	pin: bitcoin::secp256k1::PublicKey,
	guard: Option<Arc<dyn Fn(ark::VtxoId) -> anyhow::Result<()> + Send + Sync>>,
) -> (Wallet, Arc<SqliteClient>) {
	let network = bitcoin::Network::Regtest;
	let seed = WalletSeed::new_from_seed(network, &[7; 64]);
	let db = Arc::new(SqliteClient::open_with_key(f.dir.path().join(name), KEY).unwrap());
	if db.read_properties().await.unwrap().is_none() {
		db.init_wallet(&WalletProperties {
			network,
			fingerprint: seed.fingerprint(),
			server_pubkey: Some(pin),
			server_mailbox_pubkey: None,
		})
		.await
		.unwrap();
	}
	let mut config = Config::network_default(network);
	config.server_address = f.rpc_address.clone();
	config.esplora_address = Some(f.chain_address.clone());
	config.expected_server_pubkey = Some(pin);
	let wallet = Wallet::open(
		network,
		seed,
		config,
		OpenWalletArgs {
			before_recovered_exit: guard,
			run_daemon: false,
			skip_recovery: true,
			create_if_not_exists: false,
			persister: Some(db.clone()),
			lock_manager: Some(Box::new(MemoryLockManager::new())),
			..Default::default()
		},
	)
	.await
	.unwrap();
	(wallet, db)
}

async fn epoch_recovery_body(
	f: &Fixture,
	wallet: &Wallet,
	server: Keypair,
) -> ark::Vtxo<ark::vtxo::Full> {
	epoch_recovery_body_at(f, wallet, server, 0).await
}
async fn epoch_recovery_body_at(
	f: &Fixture,
	wallet: &Wallet,
	server: Keypair,
	index: u32,
) -> ark::Vtxo<ark::vtxo::Full> {
	let user = wallet.inner.seed.derive_vtxo_keypair(index);
	let (funding, vtxo) = ark::test_util::dummy::DummyTestVtxoSpec {
		amount: Amount::from_sat(20_000),
		fee: Amount::from_sat(1_000),
		user_keypair: user,
		server_keypair: server,
		expiry_height: 100_100.into(),
		exit_delta: 24.into(),
	}
	.build();
	f.state.chain_txs.lock().insert(
		format!("/tx/{}/raw", funding.compute_txid()),
		bitcoin::consensus::serialize(&funding),
	);
	f.state
		.recovery_vtxos
		.lock()
		.insert(vtxo.id(), vtxo.serialize());
	vtxo
}

async fn epoch_recovery_multistep_body(f: &Fixture, wallet: &Wallet) -> ark::Vtxo<ark::vtxo::Full> {
	let board = epoch_recovery_body(f, wallet, f.state.server).await;
	let user = wallet.inner.seed.derive_vtxo_keypair(0);
	let vtxo = ark::arkoor::ArkoorBuilder::new_with_checkpoint(
		board,
		vec![ark::arkoor::ArkoorDestination {
			total_amount: Amount::from_sat(19_000),
			policy: VtxoPolicy::new_pubkey(user.public_key()),
		}],
		vec![],
	)
	.unwrap()
	.cosign_both(&user, &f.state.server)
	.unwrap()
	.build_signed_vtxos()
	.remove(0);
	f.state
		.recovery_vtxos
		.lock()
		.insert(vtxo.id(), vtxo.serialize());
	vtxo
}

async fn direct_receipt_message(
	f: &Fixture,
	wallet: &Wallet,
	checkpoint: u64,
) -> (protos::mailbox_server::MailboxMessage, ark::VtxoId) {
	use protos::mailbox_server::{ArkoorMessage, MailboxMessage, mailbox_message::Message};

	let (user, index) = wallet.derive_store_next_keypair().await.unwrap();
	let board = epoch_recovery_body_at(f, wallet, f.state.server, index).await;
	let receipt = ark::arkoor::ArkoorBuilder::new_with_checkpoint(
		board,
		vec![ark::arkoor::ArkoorDestination {
			total_amount: Amount::from_sat(19_000),
			policy: VtxoPolicy::new_pubkey(user.public_key()),
		}],
		vec![],
	).unwrap().cosign_both(&user, &f.state.server).unwrap().build_signed_vtxos().remove(0);
	let message = MailboxMessage {
		checkpoint,
		message: Some(Message::Arkoor(ArkoorMessage {
			vtxos: vec![receipt.serialize(), receipt.serialize()],
		})),
	};
	(message, receipt.id())
}

#[tokio::test]
async fn direct_receipt_history_precedes_recovery_post_and_deduplicates_after_reopen() {
	use futures::StreamExt;
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mut notifications = wallet.subscribe_notifications();
	let (first, first_id) = direct_receipt_message(&f, &wallet, 1).await;
	let (second, second_id) = direct_receipt_message(&f, &wallet, 2).await;
	assert_ne!(first_id, second_id);
	f.state.hold_recovery_post.store(true, Ordering::SeqCst);
	let incoming = first.clone();
	let receiving_wallet = wallet.clone();
	let receive = tokio::spawn(async move { receiving_wallet.process_mailbox_message(incoming).await });
	tokio::time::timeout(Duration::from_secs(5), f.state.recovery_post_entered.notified())
		.await.unwrap();
	let event = tokio::time::timeout(Duration::from_secs(1), notifications.next()).await.unwrap().unwrap();
	let crate::WalletNotification::MovementCreated { movement } = event else {
		panic!("expected a persisted receipt notification");
	};
	let movements = wallet.history().await.unwrap();
	assert_eq!(movements.len(), 1);
	assert_eq!(movement, movements[0]);
	assert_eq!(movements[0].status, MovementStatus::Successful);
	assert_eq!(movements[0].effective_balance, bitcoin::SignedAmount::from_sat(19_000));
	assert_eq!(movements[0].output_vtxos, vec![first_id]);
	assert_eq!(wallet.spendable_vtxos().await.unwrap().len(), 1);
	wallet.chain().invalidate_tip_cache().await;
	let (local, tip, _) = wallet.local_balance().await.unwrap();
	assert!(tip.is_none());
	assert_eq!(local.spendable + local.needs_refresh, Amount::from_sat(19_000));
	let local_round = wallet.local_round_spendable_balance().await.unwrap();
	assert_eq!(local_round.vtxos.iter().map(|vtxo| vtxo.amount()).sum::<Amount>(), Amount::from_sat(19_000));
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 0);
	f.state.hold_recovery_post.store(false, Ordering::SeqCst);
	f.state.recovery_post_release.notify_one();
	assert!(receive.await.unwrap().is_continue());
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 1);
	drop(wallet);

	let wallet = f.open().await;
	assert!(wallet.process_mailbox_message(first).await.is_continue());
	assert!(wallet.process_mailbox_message(second.clone()).await.is_continue());
	assert!(wallet.process_mailbox_message(second).await.is_continue());
	let movements = wallet.history().await.unwrap();
	assert_eq!(movements.len(), 2);
	assert!(movements.iter().all(|movement| movement.status == MovementStatus::Successful &&
		movement.effective_balance == bitcoin::SignedAmount::from_sat(19_000)));
	assert_eq!(wallet.spendable_vtxos().await.unwrap().len(), 2);
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 2);
	assert_eq!(*f.state.recovery_posts.lock(), vec![
		vec![first_id.to_bytes().to_vec()], vec![second_id.to_bytes().to_vec()],
	]);
}

#[tokio::test]
async fn direct_receipt_movement_failure_keeps_checkpoint_and_attempts_recovery_post() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let (message, id) = direct_receipt_message(&f, &wallet, 1).await;
	let sql = rusqlite::Connection::open(f.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery").unwrap();
	sql.execute_batch("CREATE TRIGGER fail_receive BEFORE INSERT ON bark_movements BEGIN SELECT RAISE(FAIL, 'injected receipt movement write'); END;").unwrap();
	f.state.hold_recovery_post.store(true, Ordering::SeqCst);
	let incoming = message.clone();
	let receiving_wallet = wallet.clone();
	let receive = tokio::spawn(async move { receiving_wallet.process_mailbox_message(incoming).await });
	tokio::time::timeout(Duration::from_secs(5), f.state.recovery_post_entered.notified())
		.await.unwrap();
	// Separate local commits retain the spendable receipt if history writing fails.
	assert_eq!(wallet.spendable_vtxos().await.unwrap().len(), 1);
	assert!(wallet.history().await.unwrap().is_empty());
	assert_eq!(*f.state.recovery_posts.lock(), vec![vec![id.to_bytes().to_vec()]]);
	f.state.hold_recovery_post.store(false, Ordering::SeqCst);
	f.state.recovery_post_release.notify_one();
	assert!(receive.await.unwrap().is_break());
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 0);
	sql.execute_batch("DROP TRIGGER fail_receive").unwrap();
	drop(sql);
	drop(wallet);

	let wallet = f.open().await;
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 0);
	assert!(wallet.process_mailbox_message(message).await.is_continue());
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 1);
	assert_eq!(wallet.spendable_vtxos().await.unwrap().len(), 1);
	// Redelivery repairs history and retries the unavailable recovery post without a second credit.
	let [movement]: [crate::movement::Movement; 1] = wallet.history().await.unwrap().try_into().expect("one repaired receipt");
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.output_vtxos, [id]);
	assert_eq!(*f.state.recovery_posts.lock(), vec![vec![id.to_bytes().to_vec()]; 2]);
}

#[tokio::test]
async fn direct_receipt_vtxo_failure_retries_from_checkpoint_after_reopen() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let (message, id) = direct_receipt_message(&f, &wallet, 1).await;
	let sql = rusqlite::Connection::open(f.dir.path().join("wallet.db")).unwrap();
	sql.pragma_update(None, "key", "disposable-refresh-recovery").unwrap();
	sql.execute_batch("CREATE TRIGGER fail_receive BEFORE INSERT ON bark_vtxo_state BEGIN SELECT RAISE(FAIL, 'injected receipt VTXO write'); END;").unwrap();
	assert!(wallet.process_mailbox_message(message.clone()).await.is_break());
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 0);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert!(wallet.history().await.unwrap().is_empty());
	assert!(f.state.recovery_posts.lock().is_empty());
	sql.execute_batch("DROP TRIGGER fail_receive").unwrap();
	drop(sql);
	drop(wallet);

	let wallet = f.open().await;
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 0);
	assert!(wallet.process_mailbox_message(message).await.is_continue());
	assert_eq!(wallet.get_mailbox_checkpoint().await.unwrap(), 1);
	assert_eq!(wallet.spendable_vtxos().await.unwrap().len(), 1);
	let movements = wallet.history().await.unwrap();
	assert_eq!(movements.len(), 1);
	assert_eq!(movements[0].output_vtxos, vec![id]);
	assert_eq!(movements[0].status, MovementStatus::Successful);
	assert_eq!(*f.state.recovery_posts.lock(), vec![vec![id.to_bytes().to_vec()]]);
}

#[tokio::test]
async fn epoch_recovery_replay_replaces_only_resolved_foreign_evidence() {
	let f = Fixture::new().await;
	let pin = f.state.server.public_key();
	let (probe, evidence) = epoch_recovery_wallet(&f, "foreign-probe.db", pin).await;
	let index = probe.inner.config.vtxo_key_gap_limit + 3;
	let body = epoch_recovery_body_at(&f, &probe, f.state.server, index).await;
	let unresolved = epoch_recovery_body_at(&f, &probe, f.state.server, index + 500).await;
	evidence
		.store_vtxo_key(index, body.user_pubkey().unwrap())
		.await
		.unwrap();
	evidence
		.store_vtxos(&[(&body, &crate::vtxo::VtxoState::Locked { holder: None })])
		.await
		.unwrap();

	for (name, additional_foreign) in [
		("foreign-resolved.db", false),
		("foreign-partially-resolved.db", true),
	] {
		let (wallet, _) = epoch_recovery_wallet(&f, name, pin).await;
		let remote = |vtxo: &ark::Vtxo<ark::vtxo::Full>| protos::RecoveredVtxo {
			vtxo: vtxo.serialize(),
			derivation_index: 0, // Remote discovery does not prove ownership at this index.
			spend_state: 1,
		};
		let mut vtxos = vec![remote(&body)];
		if additional_foreign {
			vtxos.push(remote(&unresolved));
		}
		*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
			vtxos,
			nb_keys_scanned: 1,
			have_more: false,
			cursor_vtxo_id: None,
		});
		let endpoint = wallet.recovery_endpoint().await.unwrap();
		let report = wallet
			.recover_from_seed_via_store(&endpoint, Some(evidence.as_ref()))
			.await
			.unwrap();
		assert_eq!(report.xpub_supported(), Some(true));
		assert_eq!(report.recovered().ids().collect::<Vec<_>>(), [body.id()]);
		let remaining = if additional_foreign {
			vec![unresolved.id()]
		} else {
			vec![]
		};
		assert_eq!(report.foreign().ids().collect::<Vec<_>>(), remaining);
		assert_eq!(report.is_complete(), !additional_foreign);
	}
}

#[tokio::test]
async fn epoch_recovery_bounded_key_scan_matches_persisted_evidence_beyond_the_gap() {
	let f = Fixture::new().await;
	let pin = f.state.server.public_key();
	let (probe, db) = epoch_recovery_wallet(&f, "deep-scan-probe.db", pin).await;
	let body = epoch_recovery_body_at(&f, &probe, f.state.server, 1_250).await;
	db.store_vtxos(&[(&body, &crate::vtxo::VtxoState::Locked { holder: None })])
		.await.unwrap();
	let initial = probe.recovery_key_evidence().await.unwrap();
	assert_eq!((initial.matched, initial.remaining), (0, 1));
	assert_eq!(probe.scan_recovery_key_window(initial.digest, 0..1_000).await.unwrap(), Some(initial));
	assert!(db.get_last_vtxo_key_index().await.unwrap().is_none());
	assert!(probe.scan_recovery_key_window(initial.digest, 0..1_001).await.is_err());
	assert!(probe.scan_recovery_key_window(initial.digest, 100_000..100_001).await.is_err());
	drop(probe);
	drop(db);

	let (probe, db) = epoch_recovery_wallet(&f, "deep-scan-probe.db", pin).await;
	let matched = probe.scan_recovery_key_window(initial.digest, 1_000..2_000).await.unwrap().unwrap();
	assert_eq!((matched.digest, matched.matched, matched.remaining), (initial.digest, 1, 0));
	assert_eq!(db.get_last_vtxo_key_index().await.unwrap(), Some(1_250));
	assert_eq!(probe.get_vtxo_by_id(body.id()).await.unwrap().state,
		crate::vtxo::VtxoState::Locked { holder: None });

	let added = epoch_recovery_body_at(&f, &probe, f.state.server, 200).await;
	db.store_vtxos(&[(&added, &crate::vtxo::VtxoState::Locked { holder: None })])
		.await.unwrap();
	assert!(probe.scan_recovery_key_window(initial.digest, 2_000..3_000).await.unwrap().is_none());
	let changed = probe.recovery_key_evidence().await.unwrap();
	assert_ne!(changed.digest, initial.digest);
	let endpoint = probe.recovery_endpoint().await.unwrap();
	let proof = probe.inspect_seed_recovery(&endpoint).await.unwrap();
	assert_ne!(proof.report().xpub_supported(), Some(true));
	assert!(!proof.report().confirmed_empty());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn epoch_recovery_historical_pin_uses_current_auth_and_never_rekeys_or_cooperates() {
	let f = Fixture::new().await;
	let current = Keypair::new(&SECP, &mut rand::thread_rng());
	*f.state.transport_key.lock() = Some(current);
	let (probe, _) = epoch_recovery_wallet(&f, "probe.db", current.public_key()).await;
	let index = probe.inner.config.vtxo_key_gap_limit + 3;
	let vtxo = epoch_recovery_body_at(&f, &probe, f.state.server, index).await;
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![protos::RecoveredVtxo {
			vtxo: vtxo.serialize(),
			derivation_index: index,
			spend_state: 1,
		}],
		nb_keys_scanned: index + 1,
		have_more: false,
		cursor_vtxo_id: None,
	});
	let endpoint = crate::RecoveryEndpoint::connect(&probe.inner.config, bitcoin::Network::Regtest)
		.await
		.unwrap();
	let proof = probe.inspect_seed_recovery(&endpoint).await.unwrap();
	assert_eq!(proof.server_pubkey(), Some(f.state.server.public_key()));
	assert!(proof.report().is_complete() && proof.report().has_activity());
	assert!(!proof.report().confirmed_empty());
	assert_eq!(
		probe.get_vtxo_by_id(vtxo.id()).await.unwrap().state,
		crate::vtxo::VtxoState::Locked { holder: None }
	);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 0);
	assert_eq!(f.state.statuses.load(Ordering::SeqCst), 0);
	let request = f.state.xpub_requests.lock().last().unwrap().clone();
	let xpub = bitcoin::bip32::Xpub::decode(&request.xpub).unwrap();
	let auth =
		ark::recovery::XpubRecoveryAuthorization::deserialize(&request.authorization).unwrap();
	assert_eq!(xpub, probe.vtxo_xpub());
	assert!(auth.verify(&xpub, current.public_key()));
	assert!(!auth.verify(&xpub, f.state.server.public_key()));
	let seed = WalletSeed::new_from_seed(bitcoin::Network::Regtest, &[7; 64]);
	let target =
		Arc::new(SqliteClient::open_with_key(f.dir.path().join("target.db"), KEY).unwrap());
	let mut config = probe.inner.config.clone();
	config.expected_server_pubkey = proof.server_pubkey();
	Wallet::create_recovered(
		bitcoin::Network::Regtest,
		&seed,
		&config,
		target.as_ref(),
		&MemoryLockManager::new(),
		&proof,
	)
	.await
	.unwrap();
	let properties = target.read_properties().await.unwrap().unwrap();
	assert_eq!(properties.server_pubkey, Some(f.state.server.public_key()));
	assert_eq!(properties.server_mailbox_pubkey, None);
	assert!(Wallet::create_recovered(
		bitcoin::Network::Regtest,
		&seed,
		&config,
		target.as_ref(),
		&MemoryLockManager::new(),
		&proof
	)
	.await
	.is_err());
	drop(target);
	let (wallet, db) = epoch_recovery_wallet(&f, "target.db", f.state.server.public_key()).await;
	assert!(wallet.require_server().await.is_err());
	assert!(wallet.recover_from_seed().await.is_err());
	// Empty xpub response forces both mailbox body lookup and unary status fallback
	// through the same recovery transport rather than the strict wallet connection.
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![],
		nb_keys_scanned: 1,
		have_more: false,
		cursor_vtxo_id: None,
	});
	f.state
		.messages
		.lock()
		.push(protos::mailbox_server::MailboxMessage {
			checkpoint: 1,
			message: Some(
				protos::mailbox_server::mailbox_message::Message::RecoveryVtxoIds(
					protos::mailbox_server::RecoveryVtxoIdsMessage {
						vtxo_ids: vec![vtxo.id().to_bytes().to_vec()],
					},
				),
			),
		});
	f.state.recovery_vtxos.lock().clear();
	let result = wallet
		.recover_from_seed_via(&endpoint, Some(&probe))
		.await
		.unwrap();
	assert!(result.is_complete(), "{result:?}");
	assert_eq!(result.recovered().len(), 1);
	assert!(f.state.unary_fetches.load(Ordering::SeqCst) > 0);
	assert_eq!(
		db.read_properties().await.unwrap().unwrap().server_pubkey,
		Some(f.state.server.public_key())
	);
	assert!(wallet.fetch_vtxos(&[vtxo.id()]).await.is_err());
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 0);
	assert_eq!(f.state.statuses.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn epoch_recovery_empty_requires_full_complete_scan_and_spent_is_used() {
	let f = Fixture::new().await;
	let pin = f.state.server.public_key();
	let (probe, _) = epoch_recovery_wallet(&f, "probe.db", pin).await;
	let mut endpoint = crate::RecoveryEndpoint::connect(&probe.inner.config, bitcoin::Network::Regtest)
		.await
		.unwrap();
	endpoint.authorize_epoch_recovery(pin, true, Some(pin)).unwrap();
	assert!(
		!probe
			.inspect_seed_recovery(&endpoint)
			.await
			.unwrap()
			.report()
			.confirmed_empty(),
		"gap-limited fallback cannot prove empty"
	);
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![],
		nb_keys_scanned: 1,
		have_more: false,
		cursor_vtxo_id: None,
	});
	assert!(probe
		.inspect_seed_recovery(&endpoint)
		.await
		.unwrap()
		.report()
		.confirmed_empty());
	f.state.xpub_recovery.lock().as_mut().unwrap().have_more = true;
	f.state
		.xpub_recovery
		.lock()
		.as_mut()
		.unwrap()
		.nb_keys_scanned = 0;
	assert!(
		!probe
			.inspect_seed_recovery(&endpoint)
			.await
			.unwrap()
			.report()
			.confirmed_empty(),
		"nonprogress page is not confirmed empty"
	);
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![protos::RecoveredVtxo {
			vtxo: vec![255],
			derivation_index: 0,
			spend_state: 1,
		}],
		nb_keys_scanned: 1,
		have_more: false,
		cursor_vtxo_id: None,
	});
	assert!(
		!probe
			.inspect_seed_recovery(&endpoint)
			.await
			.unwrap()
			.report()
			.confirmed_empty(),
		"malformed body is not confirmed empty"
	);
	let vtxo = epoch_recovery_body(&f, &probe, f.state.server).await;
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![protos::RecoveredVtxo {
			vtxo: vtxo.serialize(),
			derivation_index: 0,
			spend_state: 2,
		}],
		nb_keys_scanned: 1,
		have_more: false,
		cursor_vtxo_id: None,
	});
	let used = probe.inspect_seed_recovery(&endpoint).await.unwrap();
	assert!(used.report().has_activity() && !used.report().confirmed_empty());
	assert!(used.report().is_complete());
	assert_eq!(used.report().skipped().ids().collect::<Vec<_>>(), [vtxo.id()]);
	assert_eq!(used.server_pubkey(), Some(f.state.server.public_key()));
	drop(probe);
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![],
		nb_keys_scanned: 1,
		have_more: false,
		cursor_vtxo_id: None,
	});
	let (probe, _) = epoch_recovery_wallet(&f, "probe.db", f.state.server.public_key()).await;
	let retained = probe.inspect_seed_recovery(&endpoint).await.unwrap();
	assert!(retained.report().has_activity() && !retained.report().confirmed_empty());
	assert_eq!(retained.server_pubkey(), Some(f.state.server.public_key()));
}

#[tokio::test]
async fn epoch_recovery_unauthorized_terminal_status_retains_existing_and_probe_states() {
	for (status, historical, trusted) in [
		(protos::VtxoSpendState::Spent, false, false),
		(protos::VtxoSpendState::Spent, true, true),
		(protos::VtxoSpendState::Unregistered, false, false),
	] {
		let f = Fixture::new().await;
		let pin = f.state.server.public_key();
		let transport = if historical {
			let current = Keypair::new(&SECP, &mut rand::thread_rng());
			*f.state.transport_key.lock() = Some(current);
			current.public_key()
		} else {
			pin
		};
		let (probe, _) = epoch_recovery_wallet(&f, "authority-probe.db", pin).await;
		let body = epoch_recovery_body(&f, &probe, f.state.server).await;
		let (wallet, db) = epoch_recovery_wallet(&f, "authority-target.db", pin).await;
		db.store_vtxos(&[(&body, &VtxoState::Spendable)]).await.unwrap();
		let entry = |state: protos::VtxoSpendState| protos::RecoveredVtxo {
			vtxo: body.serialize(),
			derivation_index: 0,
			spend_state: state as i32,
		};
		*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
			vtxos: vec![
				entry(protos::VtxoSpendState::Spendable),
				entry(status),
				entry(protos::VtxoSpendState::Spendable),
			],
			nb_keys_scanned: 1,
			have_more: false,
			cursor_vtxo_id: None,
		});
		let mut endpoint = probe.recovery_endpoint().await.unwrap();
		let different = Keypair::new(&SECP, &mut rand::thread_rng()).public_key();
		assert!(endpoint.authorize_epoch_recovery(different, true, Some(pin)).is_err());
		assert!(f.state.xpub_requests.lock().is_empty());
		endpoint.authorize_epoch_recovery(transport, trusted, Some(pin)).unwrap();
		// Duplicate page entries and the unary lookup report Spendable, but
		// the untrusted terminal evidence must remain quarantined.
		let inspected = probe.inspect_seed_recovery(&endpoint).await.unwrap();
		assert!(inspected.report().is_complete());
		assert!(inspected.report().has_activity());
		assert!(inspected.report().recovered().is_empty());
		assert!(inspected.report().failed().is_empty());
		assert_eq!(inspected.report().pending_confirmation().ids().collect::<Vec<_>>(), [body.id()]);
		assert_eq!(inspected.server_pubkey(), Some(pin));
		assert_eq!(probe.get_vtxo_by_id(body.id()).await.unwrap().state, VtxoState::EPOCH_RECOVERY_PENDING);
		let report = wallet.recover_from_seed_via(&endpoint, Some(&probe)).await.unwrap();
		assert!(report.is_complete());
		assert!(report.recovered().is_empty());
		assert!(report.skipped().is_empty());
		assert!(report.pending_confirmation().contains(body.id()));
		assert_eq!(wallet.get_vtxo_by_id(body.id()).await.unwrap().state, VtxoState::Spendable);
		drop(wallet);
		drop(db);

		// Reopen the formal store and replay only the retained probe body.
		*f.state.spend_state_override.lock() = Some(status as i32);
		f.state.xpub_recovery.lock().as_mut().unwrap().vtxos.clear();
		let (wallet, _) = epoch_recovery_wallet(&f, "authority-target.db", pin).await;
		let mut reopened = wallet.recovery_endpoint().await.unwrap();
		reopened.authorize_epoch_recovery(transport, trusted, Some(pin)).unwrap();
		let report = wallet.recover_from_seed_via(&reopened, Some(&probe)).await.unwrap();
		assert!(report.is_complete());
		assert!(report.pending_confirmation().contains(body.id()));
		assert_eq!(wallet.get_vtxo_by_id(body.id()).await.unwrap().state, VtxoState::Spendable);

		if !historical && status == protos::VtxoSpendState::Spent {
			reopened.authorize_epoch_recovery(pin, true, Some(pin)).unwrap();
			let accepted = wallet.recover_from_seed_via(&reopened, Some(&probe)).await.unwrap();
			assert!(accepted.is_complete());
			assert_eq!(wallet.get_vtxo_by_id(body.id()).await.unwrap().state, VtxoState::Spent);
		}
	}
}

#[tokio::test]
async fn epoch_recovery_quarantine_survives_reopen_and_rechecks_authenticated_evidence() {
	for confirm_own_exit in [false, true] {
		let f = Fixture::new().await;
		let pin = f.state.server.public_key();
		let (probe, _) = epoch_recovery_wallet(&f, "quarantine-probe.db", pin).await;
		let body = epoch_recovery_body(&f, &probe, f.state.server).await;
		let (wallet, db) = epoch_recovery_wallet(&f, "quarantine-target.db", pin).await;
		if confirm_own_exit {
			// An older build retained the unresolved body as an unowned lock.
			db.store_vtxos(&[(&body, &VtxoState::Locked { holder: None })]).await.unwrap();
		}
		*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
			vtxos: vec![protos::RecoveredVtxo {
				vtxo: body.serialize(),
				derivation_index: 0,
				spend_state: protos::VtxoSpendState::Spent as i32,
			}],
			nb_keys_scanned: 1,
			have_more: false,
			cursor_vtxo_id: None,
		});
		let endpoint = probe.recovery_endpoint().await.unwrap();
		let proof = probe.inspect_seed_recovery(&endpoint).await.unwrap();
		assert!(proof.report().is_complete());
		assert!(proof.report().pending_confirmation().contains(body.id()));

		// Apply must honor the saved status even when the untrusted transport
		// now reports Spendable. Fresh and previously locked formal stores agree.
		f.state.xpub_recovery.lock().as_mut().unwrap().vtxos[0].spend_state =
			protos::VtxoSpendState::Spendable as i32;
		let report = wallet.recover_from_seed_via(&endpoint, Some(&probe)).await.unwrap();
		assert!(report.is_complete());
		assert!(report.recovered().is_empty());
		assert!(report.pending_confirmation().contains(body.id()));
		assert!(wallet.has_pending_epoch_recovery().await.unwrap());
		assert_eq!(wallet.get_vtxo_by_id(body.id()).await.unwrap().state, VtxoState::EPOCH_RECOVERY_PENDING);
		assert!(!db.get_unregistered_vtxo_ids().await.unwrap().contains(&body.id()));
		assert!(wallet.force_exit_preview().await.unwrap().eligible_ids.is_empty());
		drop(wallet);
		drop(db);
		drop(probe);

		let (wallet, _) = epoch_recovery_wallet(&f, "quarantine-target.db", pin).await;
		assert!(wallet.has_pending_epoch_recovery().await.unwrap());
		if confirm_own_exit {
			let txid = body.point().txid;
			f.state.chain_txs.lock().insert(
				format!("/tx/{txid}"),
				serde_json::to_vec(&serde_json::json!({
					"txid": txid, "version": 2, "locktime": 0, "vin": [], "vout": [],
					"size": 0, "weight": 0, "fee": 0, "status": { "confirmed": false }
				})).unwrap(),
			);
			wallet.resume_pending_epoch_recovery_exits().await.unwrap();
			assert_eq!(wallet.get_vtxo_by_id(body.id()).await.unwrap().state, VtxoState::Exited);
			assert!(wallet.exit_mgr().has_recorded_exit(&[body.id()]).await.unwrap());
		} else {
			let mut verified = wallet.recovery_endpoint().await.unwrap();
			verified.authorize_epoch_recovery(pin, true, Some(pin)).unwrap();
			let report = wallet.recover_from_seed_via(&verified, None).await.unwrap();
			assert!(report.is_complete());
			assert!(report.recovered().contains(body.id()));
			assert_eq!(wallet.get_vtxo_by_id(body.id()).await.unwrap().state, VtxoState::Spendable);
		}
		assert!(!wallet.has_pending_epoch_recovery().await.unwrap());
	}
}

#[tokio::test]
async fn epoch_recovery_wrong_subtree_mixed_keys_and_existing_store_cannot_establish_a_new_pin() {
	let f = Fixture::new().await;
	let (probe, _) = epoch_recovery_wallet(&f, "probe.db", f.state.server.public_key()).await;
	let a = epoch_recovery_body(&f, &probe, f.state.server).await;
	let other = Keypair::new(&SECP, &mut rand::thread_rng());
	let b = epoch_recovery_body(&f, &probe, other).await;
	let entry = |v: &ark::Vtxo<ark::vtxo::Full>, index| protos::RecoveredVtxo {
		vtxo: v.serialize(),
		derivation_index: index,
		spend_state: 1,
	};
	let endpoint = crate::RecoveryEndpoint::connect(&probe.inner.config, bitcoin::Network::Regtest)
		.await
		.unwrap();
	let wrong_user =
		WalletSeed::new_from_seed(bitcoin::Network::Regtest, &[8; 64]).derive_vtxo_keypair(0);
	let (_, wrong_epoch) = ark::test_util::dummy::DummyTestVtxoSpec {
		amount: Amount::from_sat(20_000),
		fee: Amount::from_sat(1_000),
		user_keypair: wrong_user,
		server_keypair: f.state.server,
		expiry_height: 100_100.into(),
		exit_delta: 24.into(),
	}
	.build();
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![entry(&wrong_epoch, 0)],
		nb_keys_scanned: 2,
		have_more: false,
		cursor_vtxo_id: None,
	});
	let foreign = probe.inspect_seed_recovery(&endpoint).await.unwrap();
	assert!(!foreign.report().is_complete());
	assert_eq!(foreign.server_pubkey(), None);
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![entry(&a, 0), entry(&b, 0)],
		nb_keys_scanned: 1,
		have_more: false,
		cursor_vtxo_id: None,
	});
	let mixed = probe.inspect_seed_recovery(&endpoint).await.unwrap();
	assert_eq!(mixed.server_pubkey(), None);
	assert!(!mixed.report().is_complete());
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![entry(&a, 0)],
		nb_keys_scanned: 1,
		have_more: false,
		cursor_vtxo_id: None,
	});
	let retained_conflict = probe.inspect_seed_recovery(&endpoint).await.unwrap();
	assert_eq!(
		retained_conflict.server_pubkey(),
		None,
		"remote A alone cannot erase retained valid B evidence"
	);
	let (clean, _) = epoch_recovery_wallet(&f, "clean-probe.db", f.state.server.public_key()).await;
	let proof = clean.inspect_seed_recovery(&endpoint).await.unwrap();
	let wrong = WalletSeed::new_from_seed(bitcoin::Network::Regtest, &[8; 64]);
	let target = SqliteClient::open_with_key(f.dir.path().join("wrong.db"), KEY).unwrap();
	let mut config = probe.inner.config.clone();
	config.expected_server_pubkey = proof.server_pubkey();
	assert!(Wallet::create_recovered(
		bitcoin::Network::Regtest,
		&wrong,
		&config,
		&target,
		&MemoryLockManager::new(),
		&proof
	)
	.await
	.is_err());
	assert!(target.read_properties().await.unwrap().is_none());
}

#[tokio::test]
async fn epoch_recovery_cooperative_unclaimed_uses_original_round_owner_but_historical_does_not() {
	for historical in [false, true] {
		let f = Fixture::new().await;
		let wallet = f.open().await;
		let _original = f.submit_lost(&wallet).await;
		let accepted = f.state.accepted.lock().clone().unwrap();
		let unclaimed =
			ark::Vtxo::<ark::vtxo::Full>::deserialize(&accepted.output_vtxos[0]).unwrap();
		assert!(unclaimed.unlock_hash().is_some());
		if historical {
			*f.state.transport_key.lock() = Some(Keypair::new(&SECP, &mut rand::thread_rng()));
		}
		let current_key = f.state.info().server_pubkey;
		let (probe, _) = epoch_recovery_wallet(&f, "round-probe.db", current_key).await;
		*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
			vtxos: vec![protos::RecoveredVtxo {
				vtxo: unclaimed.serialize(),
				derivation_index: 0,
				spend_state: protos::VtxoSpendState::Unclaimed as i32,
			}],
			nb_keys_scanned: 1,
			have_more: false,
			cursor_vtxo_id: None,
		});
		let mut endpoint =
			crate::RecoveryEndpoint::connect(&probe.inner.config, bitcoin::Network::Regtest)
				.await
				.unwrap();
		endpoint.authorize_epoch_recovery(current_key, true, Some(f.state.server.public_key())).unwrap();
		let before = f.state.statuses.load(Ordering::SeqCst);
		let proof = probe.inspect_seed_recovery(&endpoint).await.unwrap();
		assert_eq!(
			proof.server_pubkey(),
			None,
			"an unclaimed output cannot establish a historical pin"
		);
		assert!(!proof.report().is_complete());
		assert_eq!(
			f.state.statuses.load(Ordering::SeqCst),
			before,
			"inspection cannot recover a delegated round"
		);
		let report = wallet
			.recover_from_seed_via(&endpoint, Some(&probe))
			.await
			.unwrap();
		assert!(!report.is_complete());
		assert_eq!(
			f.state.submits.load(Ordering::SeqCst),
			1,
			"recovery cannot submit another round"
		);
		if historical {
			assert_eq!(f.state.statuses.load(Ordering::SeqCst), before);
			assert!(wallet.pending_round_states().await.unwrap().is_empty());
		} else {
			assert!(
				f.state.statuses.load(Ordering::SeqCst) > before,
				"same-pin Apply must reach the original delegated owner"
			);
			assert!(!wallet.pending_round_states().await.unwrap().is_empty());
		}
	}
}

#[tokio::test]
async fn epoch_recovery_proved_own_exit_precedes_spent_or_unavailable_server_state() {
	for unavailable in [false, true] {
		let f = Fixture::new().await;
		let current = Keypair::new(&SECP, &mut rand::thread_rng());
		*f.state.transport_key.lock() = Some(current);
		let guards = Arc::new(AtomicUsize::new(0));
		let (probe, _) = epoch_recovery_wallet_with_guard(
			&f,
			"exit-probe.db",
			current.public_key(),
			Some({
				let guards = guards.clone();
				Arc::new(move |_| {
					guards.fetch_add(1, Ordering::SeqCst);
					Ok(())
				})
			}),
		)
		.await;
		let vtxo = epoch_recovery_multistep_body(&f, &probe).await;
		let ancestor = vtxo
			.transactions()
			.map(|item| item.tx.compute_txid())
			.find(|txid| *txid != vtxo.point().txid)
			.expect("multi-step exit chain");
		assert_ne!(ancestor, vtxo.chain_anchor().txid);
		*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
			vtxos: vec![protos::RecoveredVtxo {
				vtxo: vtxo.serialize(),
				derivation_index: 0,
				spend_state: 2,
			}],
			nb_keys_scanned: 1,
			have_more: false,
			cursor_vtxo_id: None,
		});
		*f.state.spend_state_override.lock() = Some(protos::VtxoSpendState::Spent as i32);
		f.state.chain_txs.lock().insert(format!("/tx/{}",vtxo.point().txid),serde_json::to_vec(&serde_json::json!({"txid":vtxo.point().txid,"version":2,"locktime":0,"vin":[],"vout":[],"size":0,"weight":0,"fee":0,"status":{"confirmed":false}})).unwrap());
		let mut endpoint =
			crate::RecoveryEndpoint::connect(&probe.inner.config, bitcoin::Network::Regtest)
				.await
				.unwrap();
		endpoint.authorize_epoch_recovery(current.public_key(), false, Some(f.state.server.public_key())).unwrap();
		let proof = probe.inspect_seed_recovery(&endpoint).await.unwrap();
		assert_eq!(
			guards.load(Ordering::SeqCst),
			0,
			"inspection cannot checkpoint an observed exit"
		);
		assert!(!probe
			.exit_mgr()
			.has_recorded_exit(&[vtxo.id()])
			.await
			.unwrap());
		let seed = WalletSeed::new_from_seed(bitcoin::Network::Regtest, &[7; 64]);
		let db = SqliteClient::open_with_key(f.dir.path().join("exit-target.db"), KEY).unwrap();
		let mut config = probe.inner.config.clone();
		config.expected_server_pubkey = proof.server_pubkey();
		Wallet::create_recovered(
			bitcoin::Network::Regtest,
			&seed,
			&config,
			&db,
			&MemoryLockManager::new(),
			&proof,
		)
		.await
		.unwrap();
		drop(db);
		let (wallet, db) = epoch_recovery_wallet_with_guard(
			&f,
			"exit-target.db",
			f.state.server.public_key(),
			Some({
				let guards = guards.clone();
				Arc::new(move |_| {
					guards.fetch_add(1, Ordering::SeqCst);
					Ok(())
				})
			}),
		)
		.await;
		if unavailable {
			f.state.status_unavailable.store(true, Ordering::SeqCst);
			f.state.batch_unavailable.store(true, Ordering::SeqCst);
			f.state.xpub_recovery.lock().as_mut().unwrap().vtxos.clear();
			f.state
				.messages
				.lock()
				.push(protos::mailbox_server::MailboxMessage {
					checkpoint: 1,
					message: Some(
						protos::mailbox_server::mailbox_message::Message::RecoveryVtxoIds(
							protos::mailbox_server::RecoveryVtxoIdsMessage {
								vtxo_ids: vec![vtxo.id().to_bytes().to_vec()],
							},
						),
					),
				});
		}
		let report = wallet
			.recover_from_seed_via(&endpoint, Some(&probe))
			.await
			.unwrap();
		assert_eq!(
			report.exited().len(),
			1,
			"own mempool/chain proof takes priority over remote spend state"
		);
		assert_eq!(guards.load(Ordering::SeqCst), 1);
		assert!(wallet
			.exit_mgr()
			.has_recorded_exit(&[vtxo.id()])
			.await
			.unwrap());
		f.state.chain_txs.lock().remove(&format!("/tx/{}", vtxo.point().txid));
		let retained = wallet.recover_from_seed_via(&endpoint, Some(&probe)).await.unwrap();
		assert_eq!(retained.exited().ids().collect::<Vec<_>>(), [vtxo.id()]);
		assert_eq!(guards.load(Ordering::SeqCst), 1);
		assert_eq!(
			db.read_properties().await.unwrap().unwrap().server_pubkey,
			Some(f.state.server.public_key())
		);
	}
}

#[tokio::test]
async fn epoch_recovery_anchor_alone_never_starts_exit_but_local_resume_accepts_ancestor() {
	let f = Fixture::new().await;
	let guards = Arc::new(AtomicUsize::new(0));
	let (wallet, _) = epoch_recovery_wallet_with_guard(
		&f,
		"anchor-only.db",
		f.state.server.public_key(),
		Some({
			let guards = guards.clone();
			Arc::new(move |_| {
				guards.fetch_add(1, Ordering::SeqCst);
				Ok(())
			})
		}),
	)
	.await;
	let vtxo = epoch_recovery_multistep_body(&f, &wallet).await;
	let anchor = vtxo.chain_anchor().txid;
	let status = |txid: bitcoin::Txid| {
		serde_json::to_vec(&serde_json::json!({"txid":txid,"version":2,"locktime":0,"vin":[],"vout":[],"size":0,"weight":0,"fee":0,"status":{"confirmed":false}})).unwrap()
	};
	f.state
		.chain_txs
		.lock()
		.insert(format!("/tx/{anchor}"), status(anchor));
	*f.state.xpub_recovery.lock() = Some(protos::RecoverVtxosByXpubResponse {
		vtxos: vec![protos::RecoveredVtxo {
			vtxo: vtxo.serialize(),
			derivation_index: 0,
			spend_state: 1,
		}],
		nb_keys_scanned: 1,
		have_more: false,
		cursor_vtxo_id: None,
	});
	let endpoint = wallet.recovery_endpoint().await.unwrap();
	let report = wallet.recover_from_seed_via(&endpoint, None).await.unwrap();
	assert_eq!(report.exited().len(), 0);
	assert_eq!(guards.load(Ordering::SeqCst), 0);
	assert!(wallet
		.resume_recovered_exits_local(&[vtxo.id()])
		.await
		.is_err());
	assert!(!wallet
		.exit_mgr()
		.has_recorded_exit(&[vtxo.id()])
		.await
		.unwrap());
	let ancestor = vtxo
		.transactions()
		.map(|item| item.tx.compute_txid())
		.find(|txid| *txid != vtxo.point().txid)
		.unwrap();
	assert_ne!(ancestor, anchor);
	f.state
		.chain_txs
		.lock()
		.insert(format!("/tx/{ancestor}"), status(ancestor));
	guards.store(1,Ordering::SeqCst); // Simulate the Core durable guard already committed for this exact ID.
	wallet
		.resume_recovered_exits_local(&[vtxo.id()])
		.await
		.unwrap();
	assert_eq!(guards.load(Ordering::SeqCst), 2);
	assert!(wallet
		.exit_mgr()
		.has_recorded_exit(&[vtxo.id()])
		.await
		.unwrap());
}

#[tokio::test]
async fn epoch_recovery_shared_sibling_ancestor_requires_original_force_exit_confirmation() {
    let f=Fixture::new().await;
    let guards=Arc::new(AtomicUsize::new(0));
    let (wallet,_)=epoch_recovery_wallet_with_guard(&f,"sibling-hold.db",f.state.server.public_key(),Some({let guards=guards.clone();Arc::new(move |_| {guards.fetch_add(1,Ordering::SeqCst);Ok(())})})).await;
    let board=epoch_recovery_body(&f,&wallet,f.state.server).await;
    let user=wallet.inner.seed.derive_vtxo_keypair(0);
    let siblings=ark::arkoor::ArkoorBuilder::new_with_checkpoint(board,vec![ark::arkoor::ArkoorDestination {total_amount:Amount::from_sat(9_000),policy:VtxoPolicy::new_pubkey(user.public_key())},ark::arkoor::ArkoorDestination {total_amount:Amount::from_sat(10_000),policy:VtxoPolicy::new_pubkey(user.public_key())}],vec![]).unwrap().cosign_both(&user,&f.state.server).unwrap().build_signed_vtxos();
    assert_eq!(siblings.len(),2);let own=&siblings[0];let other=&siblings[1];
    let other_txs=other.transactions().map(|item|item.tx.compute_txid()).collect::<HashSet<_>>();
    let shared=own.transactions().map(|item|item.tx.compute_txid()).find(|txid|other_txs.contains(txid)).expect("two distinct exit branches share their checkpoint ancestor");
    assert_ne!(shared,own.point().txid);assert_ne!(shared,other.point().txid);assert_ne!(shared,own.chain_anchor().txid);
    for txid in [shared,other.point().txid] {f.state.chain_txs.lock().insert(format!("/tx/{txid}"),serde_json::to_vec(&serde_json::json!({"txid":txid,"version":2,"locktime":0,"vin":[],"vout":[],"size":0,"weight":0,"fee":0,"status":{"confirmed":false}})).unwrap());}
    f.state.recovery_vtxos.lock().insert(own.id(),own.serialize());
    *f.state.xpub_recovery.lock()=Some(protos::RecoverVtxosByXpubResponse {vtxos:vec![protos::RecoveredVtxo {vtxo:own.serialize(),derivation_index:0,spend_state:1}],nb_keys_scanned:1,have_more:false,cursor_vtxo_id:None});
    let endpoint=wallet.recovery_endpoint().await.unwrap();
    let report=wallet.recover_from_seed_via(&endpoint,None).await.unwrap();
    assert!(!report.is_complete());assert_eq!(guards.load(Ordering::SeqCst),0);assert_eq!(report.exited().len(),0);
    assert_eq!(wallet.get_vtxo_by_id(own.id()).await.unwrap().state,VtxoState::Locked {holder:None});
    assert!(!wallet.exit_mgr().has_recorded_exit(&[own.id()]).await.unwrap());
    assert_eq!(wallet.force_exit_preview().await.unwrap().eligible_ids,vec![own.id()]);
    for state in [2,3,4,5] { // Every non-Spendable server answer remains held.
        *f.state.spend_state_override.lock()=Some(state);
        assert!(wallet.force_exit_preview().await.unwrap().eligible_ids.is_empty());
    }
    *f.state.spend_state_override.lock()=None;
    let normal=epoch_recovery_body_at(&f,&wallet,f.state.server,2).await;
    wallet.store_vtxos([&normal],&VtxoState::Spendable).await.unwrap();
    f.state.status_unavailable.store(true,Ordering::SeqCst);
    assert_eq!(wallet.force_exit_preview().await.unwrap().eligible_ids,vec![normal.id()],"a held unknown candidate cannot block ordinary offline Force Exit");
    f.state.status_unavailable.store(false,Ordering::SeqCst);
    assert!(wallet.start_force_exit(vec![]).await.is_err());
    assert_eq!(guards.load(Ordering::SeqCst),0);assert!(!wallet.exit_mgr().has_recorded_exit(&[own.id()]).await.unwrap());
    wallet.start_force_exit(vec![own.id(),normal.id()]).await.unwrap();
    assert!(wallet.exit_mgr().has_recorded_exit(&[own.id()]).await.unwrap());
}

#[tokio::test]
async fn refresh_recovery_wrong_inputs_keep_hint_and_later_recover_original() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	wallet.remember_refresh_notification(f.state.hash()).await.unwrap();
	let original = wallet.history_movement(mid).await.unwrap();
	f.state.wrong_inputs.store(true, Ordering::SeqCst);
	wallet.recover_refresh_submissions_locked().await.unwrap();
	let pending = wallet.history_movement(mid).await.unwrap();
	assert_eq!(pending.metadata["keychat_refresh_notifications"], serde_json::json!([f.state.hash()]));
	assert_eq!(pending.metadata["delegated_participation"], original.metadata["delegated_participation"]);
	assert_eq!(pending.status, MovementStatus::Pending);
	assert!(!pending.metadata.contains_key("delegated_round_state"));
	assert!(wallet.pending_round_states().await.unwrap().is_empty());
	for id in &original.input_vtxos {
		assert_eq!(wallet.get_vtxo_by_id(*id).await.unwrap().state,
			VtxoState::Locked { holder: Some(VtxoLockHolder::from(mid)) });
	}
	f.state.wrong_inputs.store(false, Ordering::SeqCst);
	wallet.recover_refresh_submissions_locked().await.unwrap();
	assert_eq!(f.state.statuses.load(Ordering::SeqCst), 1); // Existing check interval still applies.
	wallet.inner.movements.patch_metadata(mid, &serde_json::json!({
		"keychat_refresh_notification_checks": { f.state.hash().to_string(): jiff::Timestamp::now().as_second() - 61 },
	})).await.unwrap();
	drop(wallet);
	let wallet = f.open().await;
	assert!(wallet.reconcile_pending_refresh_movements().await.unwrap());
	let states = wallet.pending_round_states().await.unwrap();
	assert_eq!(states.len(), 1);
	assert_eq!(states[0].state().movement_id(), Some(mid));
	let recovered = wallet.history_movement(mid).await.unwrap();
	assert_eq!(recovered.input_vtxos, original.input_vtxos);
	assert_eq!(recovered.metadata["keychat_refresh_operation"], original.metadata["keychat_refresh_operation"]);
	assert_eq!(recovered.status, MovementStatus::Pending);
	assert_eq!(wallet.history().await.unwrap().len(), 1);
	assert!(wallet.spendable_vtxos().await.unwrap().is_empty());
	assert_eq!(f.state.statuses.load(Ordering::SeqCst), 2);
	assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refresh_recovery_bad_reply_does_not_block_other_original_in_same_pass() {
	for fault in ["input", "missing funding", "funding bytes", "output bytes", "funding binding", "unlock hash", "output terms", "duplicate output"] {
		let f = Fixture::new().await;
		let wallet = f.open().await;
		let bad_mid = f.submit_lost(&wallet).await;
		let original = wallet.history_movement(bad_mid).await.unwrap();
		let part: RoundParticipation = serde_json::from_value(original.metadata["delegated_participation"].clone()).unwrap();
		let bad_hash = UnlockHash::hash(&[99; 32]);
		let (tree, funding) = ark::test_util::build_signed_tree(
			HashlockVersion::V1, part.outputs.clone(), &f.state.user_cosign,
			&f.state.server, &f.state.cosign, bad_hash,
		);
		let mut bad_reply = protos::RoundParticipationStatusResponse {
			input_vtxo_ids: original.input_vtxos.iter().map(|id| id.to_bytes().to_vec()).collect(),
			round_funding_tx: Some(bitcoin::consensus::serialize(&funding)),
			output_vtxos: tree.into_cached_tree().output_vtxos().map(|v| v.serialize()).collect(),
			..f.state.accepted.lock().clone().unwrap()
		};
		match fault {
			"input" => bad_reply.input_vtxo_ids = vec![vec![1]],
			"missing funding" => bad_reply.round_funding_tx = None,
			"funding bytes" => bad_reply.round_funding_tx = Some(vec![0]),
			"output bytes" => bad_reply.output_vtxos = vec![vec![0]],
			"funding binding" => {
				let mut different = funding.clone();
				different.output[0].value += Amount::ONE_SAT;
				bad_reply.round_funding_tx = Some(bitcoin::consensus::serialize(&different));
			},
			"unlock hash" => bad_reply.output_vtxos = f.state.accepted.lock().as_ref().unwrap().output_vtxos.clone(),
			"output terms" => bad_reply.output_vtxos.clear(),
			"duplicate output" => bad_reply.output_vtxos[1] = bad_reply.output_vtxos[0].clone(),
			_ => unreachable!(),
		}
		f.state.status_replies.lock().insert(bad_hash, bad_reply);
		let healthy_part = f.participation(&wallet).await;
		let error = wallet.join_delegated_round_identified(healthy_part, Some(RoundMovement::Refresh), None, Some("healthy-original"))
			.await.err().unwrap();
		let healthy_mid = error.downcast_ref::<crate::RefreshSubmissionRecoveryRequired>().unwrap().movement_id;
		wallet.remember_refresh_notification(bad_hash).await.unwrap();
		wallet.remember_refresh_notification(f.state.hash()).await.unwrap();
		// Deterministically query the bad hash first, within the existing due-check policy.
		for mid in [bad_mid, healthy_mid] {
			wallet.inner.movements.patch_metadata(mid, &serde_json::json!({
				"keychat_refresh_notification_checks": {
					bad_hash.to_string(): jiff::Timestamp::now().as_second() - 120,
					f.state.hash().to_string(): jiff::Timestamp::now().as_second() - 61,
				},
			})).await.unwrap();
		}
		wallet.recover_refresh_submissions_locked().await.unwrap();
		let states = wallet.pending_round_states().await.unwrap();
		assert_eq!(states.len(), 1, "{fault}");
		assert_eq!(states[0].state().movement_id(), Some(healthy_mid), "{fault}");
		assert_eq!(f.state.statuses.load(Ordering::SeqCst), 2, "{fault}");
		let pending = wallet.history_movement(bad_mid).await.unwrap();
		assert_eq!(pending.status, MovementStatus::Pending, "{fault}");
		assert_eq!(pending.metadata["delegated_participation"], original.metadata["delegated_participation"], "{fault}");
		assert!(!pending.metadata.contains_key("delegated_round_state"), "{fault}");
		let hints: Vec<UnlockHash> = serde_json::from_value(pending.metadata["keychat_refresh_notifications"].clone()).unwrap();
		assert!(hints.contains(&bad_hash), "{fault}");
		assert_eq!(wallet.get_vtxo_by_id(original.input_vtxos[0]).await.unwrap().state,
			VtxoState::Locked { holder: Some(VtxoLockHolder::from(bad_mid)) }, "{fault}");
		assert!(wallet.spendable_vtxos().await.unwrap().is_empty(), "{fault}");
		let error = wallet.reconcile_pending_refresh_movements().await.unwrap_err();
		assert_eq!(error.downcast_ref::<crate::RefreshSubmissionRecoveryRequired>().unwrap().movement_id, bad_mid, "{fault}");
		assert_eq!(f.state.statuses.load(Ordering::SeqCst), 2, "{fault}");
		assert_eq!(f.state.submits.load(Ordering::SeqCst), 2, "{fault}");
		assert_eq!(wallet.history().await.unwrap().len(), 2, "{fault}");
	}
}

#[tokio::test]
async fn refresh_recovery_local_terms_and_input_owner_errors_still_propagate() {
	for corrupt_terms in [false, true] {
		let f = Fixture::new().await;
		let wallet = f.open().await;
		let mid = f.submit_lost(&wallet).await;
		wallet.remember_refresh_notification(f.state.hash()).await.unwrap();
		if corrupt_terms {
			wallet.inner.movements.patch_metadata(mid, &serde_json::json!({"scheduled_height": "invalid local height"})).await.unwrap();
		} else {
			let input = wallet.history_movement(mid).await.unwrap().input_vtxos[0];
			wallet.inner.db.update_vtxo_states_checked(&[input], VtxoState::Locked {
				holder: Some(VtxoLockHolder::Action { id: "other-owner".into() }),
			}, &[crate::vtxo::VtxoStateKind::Locked]).await.unwrap();
		}
		assert!(wallet.recover_refresh_submissions_locked().await.is_err());
		assert!(wallet.pending_round_states().await.unwrap().is_empty());
		let pending = wallet.history_movement(mid).await.unwrap();
		assert_eq!(pending.status, MovementStatus::Pending);
		assert!(!pending.metadata.contains_key("delegated_round_state"));
		assert_eq!(pending.metadata["keychat_refresh_notifications"], serde_json::json!([f.state.hash()]));
		assert_eq!(f.state.submits.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn force_exit_checked_input_admission_rejects_payment_owner_without_phantom_movement() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let id = f.participation(&wallet).await.inputs[0].id();
	let reviewed = wallet.get_vtxo_by_id(id).await.unwrap();
	let holder = VtxoLockHolder::Action {
		id: "held-payment".into(),
	};
	wallet.lock_vtxos([id], Some(holder.clone())).await.unwrap();
	let before = wallet.history().await.unwrap();
	assert!(wallet
		.exit_mgr()
		.start_exit_for_reviewed_vtxos(&[reviewed])
		.await
		.is_err());
	assert!(wallet.exit_mgr().get_exit_vtxo_ids().await.is_empty());
	assert!(f.db().get_exit_vtxo_entries().await.unwrap().is_empty());
	assert_eq!(wallet.history().await.unwrap().len(), before.len());
	assert_eq!(
		wallet.get_vtxo_by_id(id).await.unwrap().state,
		VtxoState::Locked {
			holder: Some(holder)
		}
	);
}

#[tokio::test]
async fn force_exit_checked_reservation_survives_reopen_and_cancel_restores_payment_admission() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let id = f.participation(&wallet).await.inputs[0].id();
	wallet.start_force_exit(vec![id]).await.unwrap();
	assert_eq!(
		wallet.get_vtxo_by_id(id).await.unwrap().state,
		VtxoState::Spendable
	);
	let holder = VtxoLockHolder::Action {
		id: "new-payment".into(),
	};
	assert!(wallet.lock_vtxos([id], Some(holder.clone())).await.is_err());
	assert_eq!(
		wallet.get_vtxo_by_id(id).await.unwrap().state,
		VtxoState::Spendable
	);
	let movements = wallet.history().await.unwrap();
	assert_eq!(
		movements
			.iter()
			.filter(|m| m.subsystem.name == Subsystem::EXIT.as_name())
			.count(),
		1
	);
	drop(wallet);
	let wallet = f.open().await;
	assert!(wallet.lock_vtxos([id], Some(holder.clone())).await.is_err());
	let before = f.db().get_exit_vtxo_entries().await.unwrap().remove(0);
	// An idempotent retry cannot overwrite the already recorded exit state.
	let retried = f
		.db()
		.start_exit_checked(
			crate::persist::models::StoredExit {
				history: Vec::new(),
				..crate::persist::models::StoredExit::new(&crate::exit::ExitVtxo::new(
					&wallet.get_vtxo_by_id(id).await.unwrap().vtxo,
					100_999.into(),
					None,
				))
			},
			&VtxoState::Spendable,
			crate::movement::update::MovementUpdate::new(),
		)
		.await
		.unwrap();
	assert!(!retried.1);
	assert_eq!(retried.0, before);
	wallet.exit_mgr().cancel_exit(id).await.unwrap();
	wallet.lock_vtxos([id], Some(holder.clone())).await.unwrap();
	assert_eq!(
		wallet.get_vtxo_by_id(id).await.unwrap().state,
		VtxoState::Locked {
			holder: Some(holder)
		}
	);
}

#[tokio::test]
async fn force_exit_checked_refresh_holder_relock_and_release_cannot_admit_new_payment() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let ids = wallet.history_movement(mid).await.unwrap().input_vtxos;
	wallet.start_force_exit(ids.clone()).await.unwrap();
	let holder = Some(VtxoLockHolder::from(mid));
	wallet.lock_vtxos(&ids, holder.clone()).await.unwrap();
	wallet.unlock_vtxos(&ids, holder).await.unwrap();
	assert!(wallet
		.lock_vtxos(
			&ids,
			Some(VtxoLockHolder::Action {
				id: "new-payment".into()
			})
		)
		.await
		.is_err());
	assert_eq!(
		wallet.get_vtxo_by_id(ids[0]).await.unwrap().state,
		VtxoState::Spendable
	);
	wallet.mark_vtxos_as_exited(&ids).await.unwrap();
	assert_eq!(
		wallet.get_vtxo_by_id(ids[0]).await.unwrap().state,
		VtxoState::Exited
	);
}

#[tokio::test]
async fn force_exit_checked_scope_keeps_pending_round_action_and_existing_exit_untouched() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let mid = f.submit_lost(&wallet).await;
	let m = wallet.history_movement(mid).await.unwrap();
	let part: RoundParticipation =
		serde_json::from_value(m.metadata["delegated_participation"].clone()).unwrap();
	f.db()
		.store_round_state(&RoundState::new_delegated(
			part,
			f.state.hash(),
			None,
			Some(mid),
		))
		.await
		.unwrap();
	let payment = f.participation(&wallet).await.inputs[0].id();
	let holder = VtxoLockHolder::Action {
		id: "pending-lightning".into(),
	};
	wallet
		.lock_vtxos([payment], Some(holder.clone()))
		.await
		.unwrap();
	let existing = f.participation(&wallet).await.inputs.remove(0);
	wallet
		.exit_mgr()
		.start_exit_for_vtxos(&[existing.into_bare()])
		.await
		.unwrap();
	let eligible = f.participation(&wallet).await.inputs[0].id();
	assert_eq!(
		wallet.force_exit_preview().await.unwrap().eligible_ids,
		vec![eligible]
	);
	wallet.start_force_exit(vec![eligible]).await.unwrap();
	assert_eq!(
		wallet.history_movement(mid).await.unwrap().metadata,
		m.metadata
	);
	assert_eq!(wallet.pending_round_states().await.unwrap().len(), 1);
	assert_eq!(
		wallet.get_vtxo_by_id(payment).await.unwrap().state,
		VtxoState::Locked {
			holder: Some(holder)
		}
	);
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await.len(), 2);
}

#[tokio::test]
async fn force_exit_checked_does_not_change_automatic_exit_payment_lock_semantics() {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let input = f.participation(&wallet).await.inputs.remove(0);
	let id = input.id();
	wallet
		.exit_mgr()
		.start_exit_for_vtxos(&[input.into_bare()])
		.await
		.unwrap();
	wallet
		.lock_vtxos(
			[id],
			Some(VtxoLockHolder::Action {
				id: "original-behavior".into(),
			}),
		)
		.await
		.unwrap();
}

#[tokio::test]
async fn force_exit_checked_partial_commit_keeps_only_started_inputs_and_retries_without_duplicates(
) {
	let f = Fixture::new().await;
	let wallet = f.open().await;
	let first = f.participation(&wallet).await.inputs[0].id();
	let second = f.participation(&wallet).await.inputs[0].id();
	let reviewed = wallet
		.inner
		.db
		.get_wallet_vtxos(&[first, second])
		.await
		.unwrap();
	let holder = Some(VtxoLockHolder::Action {
		id: "competing-payment".into(),
	});
	wallet.lock_vtxos([second], holder.clone()).await.unwrap();
	assert!(wallet
		.exit_mgr()
		.start_exit_for_reviewed_vtxos(&reviewed)
		.await
		.is_err());
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await, vec![first]);
	let movements = wallet.history().await.unwrap();
	let exits = movements
		.iter()
		.filter(|m| m.subsystem.name == Subsystem::EXIT.as_name())
		.collect::<Vec<_>>();
	assert_eq!(exits.len(), 1);
	assert_eq!(exits[0].input_vtxos, vec![first]);
	assert_eq!(
		wallet.get_vtxo_by_id(second).await.unwrap().state,
		VtxoState::Locked {
			holder: holder.clone()
		}
	);
	wallet.unlock_vtxos([second], holder).await.unwrap();
	wallet
		.exit_mgr()
		.start_exit_for_reviewed_vtxos(&reviewed)
		.await
		.unwrap();
	drop(wallet);
	let wallet = f.open().await;
	assert_eq!(wallet.exit_mgr().get_exit_vtxo_ids().await.len(), 2);
	let movements = wallet.history().await.unwrap();
	assert_eq!(
		movements
			.iter()
			.filter(|m| m.subsystem.name == Subsystem::EXIT.as_name())
			.count(),
		2
	);
	assert!(wallet
		.force_exit_preview()
		.await
		.unwrap()
		.eligible_ids
		.is_empty());
}
