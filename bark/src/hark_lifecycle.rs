//! A resource generation for the narrowly interruptible Hark response wait.
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;
#[derive(Default)]
struct State {
	token: CancellationToken,
	active: usize,
	stopped: bool,
	failed: bool,
}
#[derive(Default)]
pub(crate) struct HarkLifecycle {
	state: Mutex<State>,
}
pub(crate) struct HarkLease {
	owner: Arc<HarkLifecycle>,
}
impl HarkLifecycle {
	pub(crate) fn begin(self: &Arc<Self>) -> anyhow::Result<HarkLease> {
		let mut state = self.state.lock().unwrap();
		if state.stopped {
			anyhow::bail!("Hark resource generation is stopped");
		}
		state.active += 1;
		Ok(HarkLease {
			owner: self.clone(),
		})
	}
	pub(crate) fn token(&self) -> CancellationToken {
		self.state.lock().unwrap().token.clone()
	}
	pub(crate) fn stop(&self) {
		let mut state = self.state.lock().unwrap();
		state.stopped = true;
		state.token.cancel();
	}
	// A resource stop is permanent for this WalletInner. Rust releases the old
	// BarkRuntime after drain/close, then opens a fresh WalletInner with a fresh
	// token. Public daemon stop/start never changes this resource generation.
	pub(crate) fn persistence_failed(&self) {
		self.state.lock().unwrap().failed = true;
	}
	pub(crate) fn close_result(&self) -> anyhow::Result<()> {
		let state = self.state.lock().unwrap();
		if state.failed || state.active != 0 {
			anyhow::bail!(
				"Hark checkpoint persistence failed or owner has not drained; resource retained"
			);
		}
		Ok(())
	}
}
impl Drop for HarkLease {
	fn drop(&mut self) {
		self.owner.state.lock().unwrap().active -= 1;
	}
}
