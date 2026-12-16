//! Real local gRPC transport: refreshed quotes must not reuse stale server info.
use super::*;
use std::convert::Infallible;
use std::sync::{
	Mutex,
	atomic::{AtomicUsize, Ordering},
};
use tonic::codegen::{BoxFuture, Context, Poll, Service, tokio_stream::Stream};

#[derive(Clone)]
struct InfoService {
	response: Arc<Mutex<Result<protos::ArkInfo, tonic::Status>>>,
	calls: Arc<AtomicUsize>,
}
impl tonic::server::NamedService for InfoService {
	const NAME: &'static str = "bark_server.ArkService";
}
impl tonic::server::UnaryService<protos::Empty> for InfoService {
	type Response = protos::ArkInfo;
	type Future = BoxFuture<tonic::Response<Self::Response>, tonic::Status>;
	fn call(&mut self, _: tonic::Request<protos::Empty>) -> Self::Future {
		self.calls.fetch_add(1, Ordering::SeqCst);
		let response = self.response.lock().unwrap().clone();
		Box::pin(async move { response.map(tonic::Response::new) })
	}
}
impl Service<http::Request<tonic::body::Body>> for InfoService {
	type Response = http::Response<tonic::body::Body>;
	type Error = Infallible;
	type Future = BoxFuture<Self::Response, Self::Error>;
	fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		Poll::Ready(Ok(()))
	}
	fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
		assert_eq!(request.uri().path(), "/bark_server.ArkService/GetArkInfo");
		let service = self.clone();
		Box::pin(async move {
			let codec = tonic_prost::ProstCodec::<protos::ArkInfo, protos::Empty>::default();
			Ok(tonic::server::Grpc::new(codec)
				.unary(service, request)
				.await)
		})
	}
}
struct Incoming(tokio::net::TcpListener);
impl Stream for Incoming {
	type Item = std::io::Result<tokio::net::TcpStream>;
	fn poll_next(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		self.0
			.poll_accept(cx)
			.map(|result| Some(result.map(|(stream, _)| stream)))
	}
}
fn fixture() -> protos::ArkInfo {
	let secret = bitcoin::secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
	let key = bitcoin::secp256k1::PublicKey::from_secret_key(
		&bitcoin::secp256k1::Secp256k1::new(),
		&secret,
	)
	.serialize()
	.to_vec();
	protos::ArkInfo {
		network: "regtest".into(),
		server_pubkey: key.clone(),
		mailbox_pubkey: key,
		fees: Some(protos::FeeSchedule {
			board: Some(Default::default()),
			offboard: Some(Default::default()),
			refresh: Some(Default::default()),
			lightning_receive: Some(Default::default()),
			lightning_send: Some(Default::default()),
		}),
		..Default::default()
	}
}
#[test]
fn live_fee_reload_updates_cache_and_never_falls_back_on_failure() {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
		.block_on(async {
			let original = fixture();
			let response = Arc::new(Mutex::new(Ok(original.clone())));
			let calls = Arc::new(AtomicUsize::new(0));
			let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
			let addr = listener.local_addr().unwrap();
			let (stop, done) = tokio::sync::oneshot::channel::<()>();
			let service = InfoService {
				response: response.clone(),
				calls: calls.clone(),
			};
			let server = tokio::spawn(async move {
				tonic::transport::Server::builder()
					.serve_with_incoming_shutdown(service, Incoming(listener), async {
						let _ = done.await;
					})
					.await
					.unwrap();
			});
			let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
				.unwrap()
				.connect()
				.await
				.unwrap();
			let interceptor = ArkServiceInterceptor {
				pver: None,
				user_agent: "fee-test/1".parse().unwrap(),
			};
			let connection = ServerConnection {
				info: Arc::new(RwLock::new(ServerInfo::new(
					0,
					ArkInfo::try_from(original.clone()).unwrap(),
				))),
				client: ArkServiceClient::with_interceptor(channel.clone(), interceptor.clone()),
				mailbox_client: mailbox::MailboxServiceClient::with_interceptor(
					channel.clone(),
					interceptor.clone(),
				),
				board_client: board::BoardServiceClient::with_interceptor(channel, interceptor),
			};
			let mut changed = original.clone();
			changed
				.fees
				.as_mut()
				.unwrap()
				.refresh
				.as_mut()
				.unwrap()
				.base_fee_sat = 2000;
			*response.lock().unwrap() = Ok(changed.clone());
			assert_eq!(
				connection
					.refresh_ark_info()
					.await
					.unwrap()
					.fees
					.refresh
					.base_fee
					.to_sat(),
				2000
			);
			assert_eq!(
				connection.ark_info().await.fees.refresh.base_fee.to_sat(),
				2000
			);
			*response.lock().unwrap() = Err(tonic::Status::unavailable("injected"));
			assert!(connection.refresh_ark_info().await.is_err());
			let mut invalid = changed.clone();
			invalid.network = "bitcoin".into();
			*response.lock().unwrap() = Ok(invalid);
			assert!(connection.refresh_ark_info().await.is_err());
			let mut invalid = changed.clone();
			invalid
				.fees
				.as_mut()
				.unwrap()
				.refresh
				.as_mut()
				.unwrap()
				.ppm_expiry_table = vec![
				protos::PpmExpiryFeeEntry {
					expiry_blocks_threshold: 1008,
					ppm: 4000,
				},
				protos::PpmExpiryFeeEntry {
					expiry_blocks_threshold: 288,
					ppm: 2000,
				},
			];
			*response.lock().unwrap() = Ok(invalid);
			assert!(connection.refresh_ark_info().await.is_err());
			let mut invalid = changed;
			invalid.server_pubkey[0] ^= 1; // Other valid parity, different server identity.
			*response.lock().unwrap() = Ok(invalid);
			assert!(connection.refresh_ark_info().await.is_err());
			assert_eq!(
				connection.ark_info().await.fees.refresh.base_fee.to_sat(),
				2000
			);
			assert_eq!(calls.load(Ordering::SeqCst), 5);
			stop.send(()).unwrap();
			server.await.unwrap();
		});
}
