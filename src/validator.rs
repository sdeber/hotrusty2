//! Validator selection.
//!
//! * [`LeaderSelector`] — pick which validator leads a given view.
//! * [`BatchRoundRobinLeaderSelector`] — the default batched round-robin rule.
//! * [`ValidatorSelector`] — source the validator set from a routing table.
//!
//! The validator set is passed in, so a selector can be created and tested in
//! isolation.

use std::collections::BTreeMap;

use crate::data::RoutingTableEntry;
use crate::environment::ValidatorSet;

/// Selects the leader for a view.
pub trait LeaderSelector: Send + Sync {
    /// Compute the leader node id for `view_number` without changing state.
    fn calculate_leader_with_view_number(&self, view_number: i64) -> Option<String>;

    /// Compute the view number for the next leader after a timeout.
    fn calculate_view_number_for_next_leader(&self, view_number: i64) -> i64;

    /// Whether `node_id` is the current leader.
    fn is_leader(&self, node_id: &str) -> bool;

    /// Set the current leader from a view number, returning the leader id.
    fn set_leader_for_view(&mut self, view_number: i64) -> Option<String>;

    /// The current leader id.
    fn current_leader_id(&self) -> Option<String>;

    /// The current leader's routing entry.
    fn leader_info(&self) -> Option<RoutingTableEntry>;

    /// The routing entry of the leader for a specific view.
    fn leader_for_view_number(&self, view_number: i64) -> Option<RoutingTableEntry>;
}

/// A batched round-robin leader selector.
///
/// The leader is `sorted_validators[(view / batch) % n]`.  This reproduces
/// `BatchRoundRobinLeaderSelector`.
#[derive(Debug, Clone)]
pub struct BatchRoundRobinLeaderSelector {
    batch_number: i64,
    current_leader_id: Option<String>,
}

impl BatchRoundRobinLeaderSelector {
    /// Construct with an explicit batch size.
    pub fn new(batch_number: i64) -> Self {
        BatchRoundRobinLeaderSelector {
            batch_number,
            current_leader_id: None,
        }
    }

    /// The batch size.
    pub fn batch_number(&self) -> i64 {
        self.batch_number
    }
}

impl Default for BatchRoundRobinLeaderSelector {
    fn default() -> Self {
        BatchRoundRobinLeaderSelector::new(200)
    }
}

impl BatchRoundRobinLeaderSelector {
    fn choose_leader(validators: &BTreeMap<String, RoutingTableEntry>, view_number: i64, batch: i64) -> Option<String> {
        if validators.is_empty() {
            return None;
        }
        if batch == 0 {
            return None;
        }
        let count = ((view_number / batch) % validators.len() as i64) as usize;
        validators
            .values()
            .nth(count)
            .map(|entry| entry.node_id().to_string())
    }
}

/// A [`LeaderSelector`] that resolves leaders against a shared validator set.
pub struct ValidatorSetLeaderSelector<S: ValidatorSet + ?Sized> {
    inner: BatchRoundRobinLeaderSelector,
    validator_set: std::sync::Arc<S>,
}

impl<S: ValidatorSet + ?Sized> ValidatorSetLeaderSelector<S> {
    /// Construct a selector using the given validator set.
    pub fn new(batch_number: i64, validator_set: std::sync::Arc<S>) -> Self {
        ValidatorSetLeaderSelector {
            inner: BatchRoundRobinLeaderSelector::new(batch_number),
            validator_set,
        }
    }

    /// Borrow the inner batched selector.
    pub fn inner(&self) -> &BatchRoundRobinLeaderSelector {
        &self.inner
    }
}

impl<S: ValidatorSet + 'static> LeaderSelector for ValidatorSetLeaderSelector<S> {
    fn calculate_leader_with_view_number(&self, view_number: i64) -> Option<String> {
        let validators = self.validator_set.validators();
        BatchRoundRobinLeaderSelector::choose_leader(&validators, view_number, self.inner.batch_number)
    }

    fn calculate_view_number_for_next_leader(&self, view_number: i64) -> i64 {
        view_number + (view_number % self.inner.batch_number)
    }

    fn is_leader(&self, node_id: &str) -> bool {
        self.inner.current_leader_id.as_deref() == Some(node_id)
    }

    fn set_leader_for_view(&mut self, view_number: i64) -> Option<String> {
        let leader = self.calculate_leader_with_view_number(view_number);
        self.inner.current_leader_id = leader.clone();
        leader
    }

    fn current_leader_id(&self) -> Option<String> {
        self.inner.current_leader_id.clone()
    }

    fn leader_info(&self) -> Option<RoutingTableEntry> {
        self.inner
            .current_leader_id
            .as_ref()
            .and_then(|id| self.validator_set.validator(id))
    }

    fn leader_for_view_number(&self, view_number: i64) -> Option<RoutingTableEntry> {
        self.calculate_leader_with_view_number(view_number)
            .and_then(|id| self.validator_set.validator(&id))
    }
}

/// A leader selector over a plain map (handy for tests).
#[derive(Debug, Clone, Default)]
pub struct MapLeaderSelector {
    inner: BatchRoundRobinLeaderSelector,
    validators: BTreeMap<String, RoutingTableEntry>,
}

impl MapLeaderSelector {
    /// Construct from a validator map and batch size.
    pub fn new(validators: BTreeMap<String, RoutingTableEntry>, batch_number: i64) -> Self {
        MapLeaderSelector {
            inner: BatchRoundRobinLeaderSelector::new(batch_number),
            validators,
        }
    }
}

impl LeaderSelector for MapLeaderSelector {
    fn calculate_leader_with_view_number(&self, view_number: i64) -> Option<String> {
        BatchRoundRobinLeaderSelector::choose_leader(&self.validators, view_number, self.inner.batch_number)
    }

    fn calculate_view_number_for_next_leader(&self, view_number: i64) -> i64 {
        view_number + (view_number % self.inner.batch_number)
    }

    fn is_leader(&self, node_id: &str) -> bool {
        self.inner.current_leader_id.as_deref() == Some(node_id)
    }

    fn set_leader_for_view(&mut self, view_number: i64) -> Option<String> {
        let leader = self.calculate_leader_with_view_number(view_number);
        self.inner.current_leader_id = leader.clone();
        leader
    }

    fn current_leader_id(&self) -> Option<String> {
        self.inner.current_leader_id.clone()
    }

    fn leader_info(&self) -> Option<RoutingTableEntry> {
        self.inner
            .current_leader_id
            .as_ref()
            .and_then(|id| self.validators.get(id).cloned())
    }

    fn leader_for_view_number(&self, view_number: i64) -> Option<RoutingTableEntry> {
        self.calculate_leader_with_view_number(view_number)
            .and_then(|id| self.validators.get(&id).cloned())
    }
}

/// Source the validator set from a routing table.
///
/// The "fixed" selector simply reads the routing table's current validator
/// entries; in Rust this is just a function so it composes with any table.
pub fn fixed_validators(
    current_validator_entries: &BTreeMap<String, RoutingTableEntry>,
) -> BTreeMap<String, RoutingTableEntry> {
    current_validator_entries.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::RoutingTableEntry;
    use crate::crypto::from_hex;

    fn entry(index: u8, url: &str) -> RoutingTableEntry {
        let mut raw = [0u8; 32];
        raw[0] = index;
        // Use a valid BLS key generated from the seed.
        let key = crate::crypto::BlsKeyPair::from_seed({
            let mut seed = [0u8; 32];
            seed[0] = index;
            seed
        });
        let _ = from_hex;
        let _ = &mut raw;
        RoutingTableEntry::from_public_key(key.public_key_bytes(), url)
    }

    #[test]
    fn round_robin_cycles_through_validators() {
        let mut map = BTreeMap::new();
        for i in 0..4u8 {
            let e = entry(i, &format!("http://n{i}/"));
            map.insert(e.node_id().to_string(), e);
        }
        let selector = MapLeaderSelector::new(map.clone(), 10);
        // Views 0..9 all map to element 0; 10..19 to element 1, etc.
        let first = selector.calculate_leader_with_view_number(0);
        let second = selector.calculate_leader_with_view_number(10);
        assert_ne!(first, second);
        // batch calculation
        assert_eq!(selector.calculate_view_number_for_next_leader(15), 20);
    }
}
