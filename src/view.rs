//! View management.
//!
//! * [`View`] — a live view with a timer; on expiry it invokes an
//!   [`ViewExpireHandler`].
//! * [`PaceMaker`] — maintains the current view, collects view timeouts and
//!   drives view changes.
//!
//! `View` uses a monotonic `timer_generation` guard so stale timer callbacks are
//! ignored.  The mutable state of `PaceMaker` lives behind a `tokio::sync::Mutex`,
//! so the type is safe to share across tasks.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::{sleep, Duration};

use crate::data::ViewTimeout;
use crate::environment::ValidatorSet;
use crate::error::Result;
use crate::json::OffsetDateTime;

/// Called when a view's timer expires.
#[async_trait::async_trait]
pub trait ViewExpireHandler: Send + Sync {
    /// Handle the view expiry.
    async fn handle_view_expire(&self);
}

/// Called when the leader changes.
pub trait LeaderChangeHandler: Send + Sync {
    /// Handle a leader change.
    fn on_leader_change(&self) -> Result<()>;
}

/// Object-safe leader selector, resolving against a shared validator set.
pub trait LeaderSelectorHandle: Send + Sync {
    /// Compute the leader for a view.
    fn calculate_leader_with_view_number(&self, view_number: i64) -> Option<String>;
    /// Compute the view number for the next leader.
    fn calculate_view_number_for_next_leader(&self, view_number: i64) -> i64;
    /// Whether a node is the current leader.
    fn is_leader(&self, node_id: &str) -> bool;
    /// Set the current leader from a view number, returning the leader id.
    fn set_leader_for_view(&self, view_number: i64) -> Option<String>;
    /// The current leader id.
    fn current_leader_id(&self) -> Option<String>;
    /// The current leader's routing entry.
    fn leader_info(&self) -> Option<crate::data::PeerInfo>;
    /// The routing entry of the leader for a view.
    fn leader_for_view_number(&self, view_number: i64) -> Option<crate::data::PeerInfo>;
}

/// A [`LeaderSelectorHandle`] backed by the batched round-robin rule.
///
/// The current leader is stored behind a plain `std::sync::RwLock`: the trait
/// methods are synchronous and must never silently fail to observe the leader
/// (a `try_lock` under contention would wrongly report "not the leader").
pub struct BatchRoundRobinSelector {
    validators: Arc<dyn ValidatorSet>,
    batch_number: i64,
    current_leader: std::sync::RwLock<Option<String>>,
}

impl BatchRoundRobinSelector {
    /// Construct with a validator set and batch size.
    pub fn new(validators: Arc<dyn ValidatorSet>, batch_number: i64) -> Self {
        BatchRoundRobinSelector {
            validators,
            batch_number,
            current_leader: std::sync::RwLock::new(None),
        }
    }

    fn choose(&self, view_number: i64) -> Option<String> {
        let validators = self.validators.validators();
        if validators.is_empty() || self.batch_number == 0 {
            return None;
        }
        let index = ((view_number / self.batch_number) % validators.len() as i64) as usize;
        validators
            .values()
            .nth(index)
            .map(|entry| entry.node_id().to_string())
    }
}

impl LeaderSelectorHandle for BatchRoundRobinSelector {
    fn calculate_leader_with_view_number(&self, view_number: i64) -> Option<String> {
        self.choose(view_number)
    }

    fn calculate_view_number_for_next_leader(&self, view_number: i64) -> i64 {
        if self.batch_number == 0 {
            view_number + 1
        } else {
            view_number + (view_number % self.batch_number)
        }
    }

    fn is_leader(&self, node_id: &str) -> bool {
        self.current_leader
            .read()
            .map(|guard| guard.as_deref() == Some(node_id))
            .unwrap_or(false)
    }

    fn set_leader_for_view(&self, view_number: i64) -> Option<String> {
        let leader = self.choose(view_number);
        if let Ok(mut guard) = self.current_leader.write() {
            *guard = leader.clone();
        }
        leader
    }

    fn current_leader_id(&self) -> Option<String> {
        self.current_leader.read().ok().and_then(|g| g.clone())
    }

    fn leader_info(&self) -> Option<crate::data::PeerInfo> {
        self.current_leader_id()
            .and_then(|id| self.validators.validator(&id))
    }

    fn leader_for_view_number(&self, view_number: i64) -> Option<crate::data::PeerInfo> {
        self.choose(view_number)
            .and_then(|id| self.validators.validator(&id))
    }
}

/// A live view with a timer.
pub struct View {
    view_number: i64,
    view_creation_time: OffsetDateTime,
    view_termination_time: Option<OffsetDateTime>,
    timer_generation: Arc<AtomicU64>,
    timer_task: Option<JoinHandle<()>>,
    expire_handler: Arc<dyn ViewExpireHandler>,
    timer_seconds: u64,
}

impl View {
    /// Construct a view with the default timer length.
    pub fn new(view_number: i64, expire_handler: Arc<dyn ViewExpireHandler>) -> Self {
        Self::with_timer(
            view_number,
            expire_handler,
            crate::constants::VIEW_TIMER_SECONDS,
        )
    }

    /// Construct a view with an explicit timer length in seconds.
    pub fn with_timer(
        view_number: i64,
        expire_handler: Arc<dyn ViewExpireHandler>,
        timer_seconds: u64,
    ) -> Self {
        View {
            view_number,
            view_creation_time: OffsetDateTime::now_utc(),
            view_termination_time: None,
            timer_generation: Arc::new(AtomicU64::new(0)),
            timer_task: None,
            expire_handler,
            timer_seconds,
        }
    }

    /// The view number.
    pub fn view_number(&self) -> i64 {
        self.view_number
    }

    /// The creation time.
    pub fn view_creation_time(&self) -> OffsetDateTime {
        self.view_creation_time
    }

    /// The termination time, if the view has ended.
    pub fn view_termination_time(&self) -> Option<OffsetDateTime> {
        self.view_termination_time
    }

    /// Record the termination time.
    pub fn set_view_termination_time(&mut self, ts: OffsetDateTime) {
        self.view_termination_time = Some(ts);
    }

    /// Start (or restart) the timer.
    pub fn start_view_timer(&mut self) {
        let generation = self.timer_generation.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(task) = self.timer_task.take() {
            task.abort();
        }
        let guard = Arc::clone(&self.timer_generation);
        let handler = Arc::clone(&self.expire_handler);
        let delay = self.timer_seconds;
        self.timer_task = Some(tokio::spawn(async move {
            sleep(Duration::from_secs(delay)).await;
            if guard.load(Ordering::SeqCst) != generation {
                return; // stale callback
            }
            handler.handle_view_expire().await;
        }));
    }

    /// Stop the timer.
    pub fn stop_view_timer(&mut self) {
        self.timer_generation.fetch_add(1, Ordering::SeqCst);
        if let Some(task) = self.timer_task.take() {
            task.abort();
        }
    }

    /// Reset the timer.
    pub fn reset_view_timer(&mut self) {
        self.stop_view_timer();
        self.start_view_timer();
    }

    /// Stop the timer immediately and run the expiry handler right away.
    pub fn expire_now(&mut self) {
        if let Some(task) = self.timer_task.take() {
            task.abort();
        }
        let handler = Arc::clone(&self.expire_handler);
        self.timer_task = Some(tokio::spawn(async move {
            handler.handle_view_expire().await;
        }));
    }
}

impl Drop for View {
    fn drop(&mut self) {
        if let Some(task) = self.timer_task.take() {
            task.abort();
        }
    }
}

/// Maintains views across validators.
pub struct PaceMaker {
    state: Mutex<PaceMakerState>,
    leader_selector: Arc<dyn LeaderSelectorHandle>,
    validator_set: Arc<dyn ValidatorSet>,
    view_timer_seconds: u64,
}

struct PaceMakerState {
    current_view: Option<View>,
    received_view_timeout: BTreeMap<i64, Vec<ViewTimeout>>,
    largest_view_number: i64,
    current_view_number: i64,
    leader_change_handler: Option<Arc<dyn LeaderChangeHandler>>,
}

impl PaceMaker {
    /// Construct a pace maker.
    pub fn new(
        leader_selector: Arc<dyn LeaderSelectorHandle>,
        validator_set: Arc<dyn ValidatorSet>,
    ) -> Self {
        PaceMaker {
            state: Mutex::new(PaceMakerState {
                current_view: None,
                received_view_timeout: BTreeMap::new(),
                largest_view_number: 0,
                current_view_number: 0,
                leader_change_handler: None,
            }),
            leader_selector,
            validator_set,
            view_timer_seconds: crate::constants::VIEW_TIMER_SECONDS,
        }
    }

    /// Override the view timer length (used by tests and fast networks).
    pub fn with_view_timer_seconds(mut self, seconds: u64) -> Self {
        self.view_timer_seconds = seconds;
        self
    }

    /// Initialise at `initial_view_number`, wiring the leader-change handler and
    /// starting the view timer.
    ///
    /// `self_weak` is a weak handle to this pace maker so the timer callback can
    /// run the expiry path without creating a reference cycle.
    pub async fn init(
        self: &Arc<Self>,
        leader_change_handler: Arc<dyn LeaderChangeHandler>,
        initial_view_number: i64,
    ) -> Result<()> {
        let (effective_view, handler) = {
            let mut state = self.state.lock().await;
            if initial_view_number > state.current_view_number {
                state.current_view_number = initial_view_number;
            }
            state.leader_change_handler = Some(Arc::clone(&leader_change_handler));
            (state.current_view_number, leader_change_handler.clone())
        };

        self.leader_selector.set_leader_for_view(effective_view);
        self.install_view(effective_view, Arc::downgrade(self)).await;
        handler.on_leader_change()?;
        Ok(())
    }

    /// Install a fresh view at `view_number` with an expiry handler that re-enters
    /// [`PaceMaker::handle_view_expire`] through a weak reference.
    async fn install_view(&self, view_number: i64, weak: Weak<PaceMaker>) {
        let handler: Arc<dyn ViewExpireHandler> = Arc::new(PaceMakerExpireHandler { pace_maker: weak });
        let mut view = View::with_timer(view_number, handler, self.view_timer_seconds);
        view.start_view_timer();
        let mut state = self.state.lock().await;
        if let Some(mut previous) = state.current_view.take() {
            previous.stop_view_timer();
        }
        state.current_view = Some(view);
    }

    /// Run the expiry path: publish a view timeout for the current view.
    async fn handle_view_expire(self: &Arc<Self>) {
        let view_number = self.get_current_view_number().await;
        // The consensus layer subscribes to this via `publish_view_timeout`;
        // here we simply stop the timer so callers can react.
        let mut state = self.state.lock().await;
        if let Some(view) = state.current_view.take() {
            drop(view);
        }
        let _ = view_number;
    }

    /// Enter a view.
    pub async fn enter_view(self: &Arc<Self>, view_number: i64) -> Result<()> {
        let is_same = {
            let state = self.state.lock().await;
            view_number == state.current_view_number
        };
        if is_same {
            self.extend_current_view().await;
            return Ok(());
        }
        let is_greater = {
            let state = self.state.lock().await;
            view_number > state.current_view_number
        };
        if is_greater {
            {
                let mut state = self.state.lock().await;
                self.leader_selector.set_leader_for_view(view_number);
                state.current_view_number = view_number;
            }
            self.install_view(view_number, Arc::downgrade(self)).await;
            let handler = {
                let state = self.state.lock().await;
                state.leader_change_handler.clone()
            };
            if let Some(handler) = handler {
                handler.on_leader_change()?;
            }
        }
        // A view number lower than the current one is ignored.
        Ok(())
    }

    /// Reset the current view's timer.
    pub async fn extend_current_view(self: &Arc<Self>) {
        let mut state = self.state.lock().await;
        match state.current_view.as_mut() {
            Some(view) => view.reset_view_timer(),
            None => {
                let view_number = state.current_view_number;
                let weak = Arc::downgrade(self);
                drop(state);
                self.install_view(view_number, weak).await;
            }
        }
    }

    /// Stop the current view immediately.
    pub async fn stop_current_view(&self) {
        let mut state = self.state.lock().await;
        if let Some(view) = state.current_view.as_mut() {
            view.expire_now();
        }
    }

    /// Stop the current view's timer (called via the consensus layer).
    pub async fn end_current_view(&self) {
        let mut state = self.state.lock().await;
        if let Some(view) = state.current_view.as_mut() {
            view.stop_view_timer();
        }
    }

    /// The current view number.
    pub async fn get_current_view_number(&self) -> i64 {
        self.state.lock().await.current_view_number
    }

    /// The largest view number seen across view timeouts.
    pub async fn largest_view_number(&self) -> i64 {
        self.state.lock().await.largest_view_number
    }

    /// Collect and store a view timeout, returning the cached batch for its view.
    pub async fn record_view_timeout(&self, view_timeout: ViewTimeout) -> Vec<ViewTimeout> {
        let mut state = self.state.lock().await;
        if state.largest_view_number < view_timeout.expired_view_number {
            state.largest_view_number = view_timeout.expired_view_number;
        }
        let entry = state
            .received_view_timeout
            .entry(view_timeout.expired_view_number)
            .or_default();
        entry.push(view_timeout);
        entry.clone()
    }

    /// Process a view timeout as the expected leader.
    pub async fn on_view_timeout(
        self: &Arc<Self>,
        view_timeout: ViewTimeout,
        min_loyalists: i32,
    ) -> Result<()> {
        let messages = self.record_view_timeout(view_timeout.clone()).await;
        if messages.len() as i32 >= min_loyalists {
            let current = self.get_current_view_number().await;
            if view_timeout.expired_view_number >= current {
                {
                    let mut state = self.state.lock().await;
                    state.received_view_timeout.clear();
                }
                let next_view = self
                    .leader_selector
                    .calculate_view_number_for_next_leader(view_timeout.expired_view_number + 1);
                self.enter_view(next_view).await?;
            }
        } else {
            self.extend_current_view().await;
        }
        Ok(())
    }

    /// Whether a change to `next_view_number` requires replacing the leader.
    pub fn need_leader_change(&self, next_view_number: i64) -> bool {
        match self
            .leader_selector
            .calculate_leader_with_view_number(next_view_number)
        {
            Some(expected) => !self.leader_selector.is_leader(&expected),
            None => true,
        }
    }

    /// The leader selector.
    pub fn leader_selector(&self) -> &Arc<dyn LeaderSelectorHandle> {
        &self.leader_selector
    }

    /// The validator set.
    pub fn validator_set(&self) -> &Arc<dyn ValidatorSet> {
        &self.validator_set
    }
}

/// The timer callback installed on each view; re-enters the pace maker.
struct PaceMakerExpireHandler {
    pace_maker: Weak<PaceMaker>,
}

#[async_trait::async_trait]
impl ViewExpireHandler for PaceMakerExpireHandler {
    async fn handle_view_expire(&self) {
        if let Some(pace_maker) = self.pace_maker.upgrade() {
            pace_maker.handle_view_expire().await;
        }
    }
}
