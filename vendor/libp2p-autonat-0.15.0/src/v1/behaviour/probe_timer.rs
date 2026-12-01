use std::{
    task::{Context, Poll},
    time::Duration,
};

use futures::FutureExt;
use futures_timer::Delay;
use web_time::Instant;

pub(super) struct ProbeTimer {
    due: Instant,
    armed: Option<Delay>,
}

impl ProbeTimer {
    pub(super) fn new(delay: Duration) -> Self {
        Self {
            due: Self::due_after(delay),
            armed: Some(Delay::new(delay)),
        }
    }

    pub(super) fn paused(&self) -> bool {
        self.armed.is_none()
    }

    pub(super) fn set_paused(&mut self, paused: bool) -> bool {
        if self.paused() == paused {
            return false;
        }
        self.armed =
            (!paused).then(|| Delay::new(self.due.saturating_duration_since(Instant::now())));
        true
    }

    pub(super) fn reset(&mut self, delay: Duration) {
        self.due = Self::due_after(delay);
        if let Some(timer) = &mut self.armed {
            timer.reset(delay);
        }
    }

    fn due_after(delay: Duration) -> Instant {
        let now = Instant::now();
        now.checked_add(delay)
            .unwrap_or_else(|| now + Duration::from_secs(30 * 365 * 86_400))
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.armed
            .as_mut()
            .map_or(Poll::Pending, |timer| timer.poll_unpin(cx))
    }
}
