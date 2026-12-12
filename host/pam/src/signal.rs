//! Sends the cancel push when the process is interrupted mid-request.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

type Hook = Box<dyn FnOnce() + Send>;

/// A cancel hook that a signal runs before exiting.
#[derive(Clone, Default)]
pub struct Interrupt {
    hook: Arc<Mutex<Option<Hook>>>,
}

impl Interrupt {
    /// Handles no signals. For tests.
    pub fn inert() -> Self {
        Self::default()
    }

    /// Exits 1 on SIGINT, SIGTERM or SIGHUP, after running the armed hook.
    pub fn install() -> io::Result<Self> {
        let interrupt = Self::default();
        let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
        let handler = interrupt.clone();

        thread::Builder::new()
            .name("signals".into())
            .spawn(move || {
                // Blocks until the first signal.
                signals.forever().next();

                // The lock is held until exit, so no `arm` or `disarm` runs after a signal.
                let mut hook = handler.lock();

                if let Some(hook) = hook.take() {
                    hook();
                }

                std::process::exit(1);
            })?;

        Ok(interrupt)
    }

    pub fn arm(&self, hook: impl FnOnce() + Send + 'static) {
        *self.lock() = Some(Box::new(hook));
    }

    /// Runs the armed hook now. Holding the lock means a signal can't run it a second time.
    pub fn fire(&self) {
        let mut hook = self.lock();

        if let Some(hook) = hook.take() {
            hook();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Hook>> {
        self.hook.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fire_runs_the_hook_once() {
        let interrupt = Interrupt::inert();
        let runs = Arc::new(Mutex::new(0));
        let count = Arc::clone(&runs);

        interrupt.arm(move || *count.lock().unwrap() += 1);
        interrupt.fire();
        interrupt.fire();

        assert_eq!(*runs.lock().unwrap(), 1);
    }
}
