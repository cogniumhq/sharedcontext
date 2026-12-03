//! Per-node debounce: the service hands the adapter a fresh view every time a node's
//! fold changes; the adapter coalesces them per node for a window (default 2 s) and renders the
//! *latest* view once, whole-body. There are no delta writes, so dropping intermediate views
//! loses nothing.
//!
//! Time is explicit (`Instant` passed in) so the policy is testable without sleeping; `Debouncer`
//! is a plain state machine the caller drives from a timer or an event loop.

use crate::github::view::NodeView;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const DEFAULT_WINDOW: Duration = Duration::from_secs(2);

#[derive(Debug)]
struct Pending {
    view: NodeView,
    /// First time this node was scheduled in the current burst (for `max_delay`).
    first: Instant,
    /// Fires when no new view arrived for `window`.
    due: Instant,
}

#[derive(Debug)]
pub struct Debouncer {
    window: Duration,
    /// Upper bound on how long a node can be postponed by a continuous stream of updates.
    max_delay: Duration,
    pending: BTreeMap<String, Pending>,
}

impl Default for Debouncer {
    fn default() -> Self {
        Self::new(DEFAULT_WINDOW)
    }
}

impl Debouncer {
    pub fn new(window: Duration) -> Self {
        Debouncer { window, max_delay: window * 10, pending: BTreeMap::new() }
    }

    pub fn with_max_delay(mut self, max_delay: Duration) -> Self {
        self.max_delay = max_delay;
        self
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    /// Schedule (or reschedule) a node with its latest view.
    pub fn schedule(&mut self, view: NodeView, now: Instant) {
        let id = view.id.clone();
        match self.pending.get_mut(&id) {
            Some(p) => {
                p.view = view;
                p.due = (now + self.window).min(p.first + self.max_delay);
            }
            None => {
                self.pending.insert(id, Pending { view, first: now, due: now + self.window });
            }
        }
    }

    /// Views whose window has elapsed, removed from the queue, in id order.
    pub fn due(&mut self, now: Instant) -> Vec<NodeView> {
        let ids: Vec<String> = self.pending.iter().filter(|(_, p)| p.due <= now).map(|(k, _)| k.clone()).collect();
        ids.into_iter().filter_map(|id| self.pending.remove(&id)).map(|p| p.view).collect()
    }

    /// Everything, regardless of timing (shutdown / explicit flush).
    pub fn drain(&mut self) -> Vec<NodeView> {
        std::mem::take(&mut self.pending).into_values().map(|p| p.view).collect()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// When the next node becomes due, if any (for the caller's timer).
    pub fn next_due(&self) -> Option<Instant> {
        self.pending.values().map(|p| p.due).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(id: &str, state: &str) -> NodeView {
        NodeView { id: id.into(), kind: "issue".into(), state: state.into(), ..Default::default() }
    }

    #[test]
    fn coalesces_to_latest_view_per_node() {
        let t0 = Instant::now();
        let mut d = Debouncer::new(Duration::from_secs(2));
        d.schedule(view("tk_a", "ready"), t0);
        d.schedule(view("tk_a", "claimed"), t0 + Duration::from_millis(500));
        d.schedule(view("tk_b", "ready"), t0 + Duration::from_millis(600));
        assert_eq!(d.pending_count(), 2);
        assert!(d.due(t0 + Duration::from_secs(2)).is_empty(), "tk_a was rescheduled at +0.5 s");
        let fired = d.due(t0 + Duration::from_millis(2600));
        assert_eq!(fired.len(), 2);
        assert_eq!(fired[0].id, "tk_a");
        assert_eq!(fired[0].state, "claimed", "whole-body render of the latest view");
        assert_eq!(d.pending_count(), 0);
    }

    #[test]
    fn max_delay_bounds_a_busy_node() {
        let t0 = Instant::now();
        let mut d = Debouncer::new(Duration::from_secs(2)).with_max_delay(Duration::from_secs(5));
        for i in 0..20 {
            d.schedule(view("tk_a", "ready"), t0 + Duration::from_millis(400 * i));
        }
        assert_eq!(d.due(t0 + Duration::from_secs(5)).len(), 1);
    }
}
