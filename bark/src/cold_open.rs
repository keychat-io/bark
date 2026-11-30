//! Stoppable read-only waits, never a database or financial recovery future.
#[derive(Debug)]
pub struct ColdReadStopped;
impl std::fmt::Display for ColdReadStopped {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("Wallet cold read stopped")
	}
}
impl std::error::Error for ColdReadStopped {}
pub(crate) async fn read<T>(
	stop: Option<&tokio::sync::watch::Receiver<bool>>,
	operation: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
	let Some(stop) = stop else {
		return operation.await;
	};
	let mut stop = stop.clone();
	tokio::select! {
		biased;
		result = operation => result,
		_ = async {
			loop {
				if *stop.borrow_and_update() { break; }
				if stop.changed().await.is_err() { std::future::pending::<()>().await; }
			}
		} => Err(ColdReadStopped.into()),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	#[tokio::test]
	async fn cold_read_response_ready_wins_stop_and_recovery_owner_is_not_canceled() {
		let (stop, signal) = tokio::sync::watch::channel(true);
		assert_eq!(read(Some(&signal), async { Ok(42) }).await.unwrap(), 42);
		assert!(
			read(Some(&signal), std::future::pending::<anyhow::Result<()>>())
				.await
				.unwrap_err()
				.downcast_ref::<ColdReadStopped>()
				.is_some()
		);
		let (release, recovery) = tokio::sync::oneshot::channel();
		// The new-wallet creation/recovery boundary deliberately supplies no read
		// signal. Stop cannot drop the future even though its source is stopped.
		let owner = tokio::spawn(async move {
			read(None, async {
				recovery.await?;
				Ok(73)
			})
			.await
		});
		stop.send_replace(true);
		assert!(!owner.is_finished());
		release.send(()).unwrap();
		assert_eq!(owner.await.unwrap().unwrap(), 73);
	}
}
