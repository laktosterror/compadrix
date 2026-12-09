//! Tracks whether the daemon is doing anything, for idle exit.

use std::{
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::io::{AsyncRead, ReadBuf};

#[derive(Debug)]
struct Inner {
    in_flight: AtomicUsize,
    last: Mutex<Instant>,
}

#[derive(Debug, Clone)]
pub struct Activity(Arc<Inner>);

impl Default for Activity {
    fn default() -> Self {
        Self(Arc::new(Inner {
            in_flight: AtomicUsize::new(0),
            last: Mutex::new(Instant::now()),
        }))
    }
}

impl Activity {
    fn touch(&self) {
        if let Ok(mut last) = self.0.last.lock() {
            *last = Instant::now();
        }
    }

    /// Mark work as in progress until the guard drops.
    #[must_use]
    pub fn guard(&self) -> ActivityGuard {
        self.0.in_flight.fetch_add(1, Ordering::SeqCst);
        self.touch();
        ActivityGuard(self.clone())
    }

    /// Time since the last activity ended, or `None` while work is in flight.
    #[must_use]
    pub fn idle_for(&self) -> Option<Duration> {
        if self.0.in_flight.load(Ordering::SeqCst) > 0 {
            return None;
        }
        self.0.last.lock().ok().map(|last| last.elapsed())
    }
}

#[derive(Debug)]
pub struct ActivityGuard(Activity);

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        self.0.touch();
        self.0.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A reader that holds on to something (an activity guard, a download
/// permit) for as long as it lives.
pub struct Guarded<R, G = ActivityGuard> {
    inner: R,
    _guard: G,
}

impl<R, G> Guarded<R, G> {
    pub const fn new(inner: R, guard: G) -> Self {
        Self {
            inner,
            _guard: guard,
        }
    }
}

impl<R, G> std::fmt::Debug for Guarded<R, G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guarded").finish_non_exhaustive()
    }
}

impl<R: AsyncRead + Unpin, G: Unpin> AsyncRead for Guarded<R, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_blocks_idle() {
        let a = Activity::default();
        assert!(a.idle_for().is_some());
        let g = a.guard();
        assert!(a.idle_for().is_none());
        drop(g);
        assert!(a.idle_for().is_some());
    }
}
