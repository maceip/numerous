//! Epoch management for cluster state transitions.
//!
//! An **Epoch** represents a fixed configuration of the MPC cluster:
//! which nodes are members, what sharing threshold is used, and what
//! key material is active. Membership changes and key rotations
//! increment the epoch.
//!
//! The ADKR (Asynchronous Distributed Key Reconfiguration) model ensures
//! that no protocol execution spans two epochs — the forwarder blocks
//! until all nodes confirm the new epoch.

use std::collections::BTreeMap;
use jesseq_primitives::fp::Fp61;
use jesseq_resharding::node::{NodeId, ClusterConfig};

/// Monotonically increasing epoch identifier.
pub type EpochId = u64;

/// The lifecycle state of an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpochState {
    /// Epoch is being prepared (transition in progress).
    Preparing,
    /// All nodes have confirmed; epoch is active.
    Active,
    /// Epoch has been superseded by a newer one.
    Retired,
}

/// A snapshot of the cluster at a specific epoch.
#[derive(Clone, Debug)]
pub struct Epoch {
    /// The epoch identifier (monotonically increasing).
    pub id: EpochId,
    /// Current lifecycle state.
    pub state: EpochState,
    /// The cluster configuration for this epoch.
    pub config: ClusterConfig,
    /// Per-node share commitments (BLAKE3 hashes of shares).
    pub share_commitments: BTreeMap<NodeId, [u8; 32]>,
    /// Per-node confirmation of epoch transition.
    confirmations: BTreeMap<NodeId, bool>,
}

impl Epoch {
    /// Create a new epoch in Preparing state.
    pub fn new(id: EpochId, config: ClusterConfig) -> Self {
        let confirmations = config
            .node_list()
            .into_iter()
            .map(|n| (n, false))
            .collect();
        Self {
            id,
            state: EpochState::Preparing,
            config,
            share_commitments: BTreeMap::new(),
            confirmations,
        }
    }

    /// Record a node's confirmation of the epoch transition.
    pub fn confirm_node(&mut self, node_id: NodeId) -> bool {
        if let Some(confirmed) = self.confirmations.get_mut(&node_id) {
            *confirmed = true;
            // Check if all nodes have confirmed
            if self.confirmations.values().all(|&c| c) {
                self.state = EpochState::Active;
                return true; // Epoch is now active
            }
        }
        false
    }

    /// Check if all nodes have confirmed.
    pub fn is_fully_confirmed(&self) -> bool {
        self.state == EpochState::Active
    }

    /// Record a share commitment for a node.
    pub fn set_commitment(&mut self, node_id: NodeId, commitment: [u8; 32]) {
        self.share_commitments.insert(node_id, commitment);
    }

    /// Retire this epoch (after a new epoch becomes active).
    pub fn retire(&mut self) {
        self.state = EpochState::Retired;
    }

    /// Get the number of nodes that have confirmed.
    pub fn confirmation_count(&self) -> usize {
        self.confirmations.values().filter(|&&c| c).count()
    }

    /// Get the number of nodes still pending confirmation.
    pub fn pending_count(&self) -> usize {
        self.confirmations.values().filter(|&&c| !c).count()
    }
}

/// Manages the epoch lifecycle and history.
///
/// Ensures atomic epoch switches: the cluster won't process protocol
/// messages until all nodes have confirmed the current epoch.
pub struct EpochManager {
    /// The current active epoch.
    pub(crate) current: Epoch,
    /// Next epoch ID to assign.
    next_id: EpochId,
    /// History of past epochs (for audit/rollback).
    history: Vec<Epoch>,
}

impl EpochManager {
    /// Create a new EpochManager with an initial configuration.
    pub fn new(config: ClusterConfig) -> Self {
        let mut epoch = Epoch::new(0, config);
        // Auto-confirm initial epoch (bootstrap)
        let nodes: Vec<NodeId> = epoch.config.node_list();
        for node in nodes {
            epoch.confirm_node(node);
        }
        Self {
            current: epoch,
            next_id: 1,
            history: Vec::new(),
        }
    }

    /// Get the current epoch.
    pub fn current(&self) -> &Epoch {
        &self.current
    }

    /// Get the current epoch ID.
    pub fn current_id(&self) -> EpochId {
        self.current.id
    }

    /// Check if the cluster is in a stable (Active) state.
    pub fn is_stable(&self) -> bool {
        self.current.state == EpochState::Active
    }

    /// Begin a new epoch with the given configuration.
    ///
    /// The current epoch is retired, and the new one starts in Preparing state.
    /// Returns the new epoch ID.
    pub fn begin_transition(&mut self, new_config: ClusterConfig) -> EpochId {
        let new_id = self.next_id;
        self.next_id += 1;

        // Retire the current epoch
        self.current.retire();
        self.history.push(self.current.clone());

        // Create the new epoch
        self.current = Epoch::new(new_id, new_config);
        new_id
    }

    /// Record a node's confirmation of the current epoch.
    /// Returns true if this confirmation made the epoch Active.
    pub fn confirm_node(&mut self, node_id: NodeId) -> bool {
        self.current.confirm_node(node_id)
    }

    /// Get epoch history length.
    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    /// Compute a commitment for a share value at the current epoch.
    pub fn commit_share(epoch_id: EpochId, node_id: NodeId, share: Fp61) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&epoch_id.to_le_bytes());
        hasher.update(&node_id.to_le_bytes());
        hasher.update(&share.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Verify a share commitment.
    pub fn verify_commitment(
        epoch_id: EpochId,
        node_id: NodeId,
        share: Fp61,
        expected: &[u8; 32],
    ) -> bool {
        let computed = Self::commit_share(epoch_id, node_id, share);
        computed == *expected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> ClusterConfig {
        ClusterConfig::new(vec![1, 2, 3], 1)
    }

    #[test]
    fn epoch_lifecycle() {
        let mut epoch = Epoch::new(0, test_config());
        assert_eq!(epoch.state, EpochState::Preparing);
        assert_eq!(epoch.pending_count(), 3);

        epoch.confirm_node(1);
        assert_eq!(epoch.confirmation_count(), 1);
        assert_eq!(epoch.state, EpochState::Preparing);

        epoch.confirm_node(2);
        assert_eq!(epoch.state, EpochState::Preparing);

        let activated = epoch.confirm_node(3);
        assert!(activated);
        assert_eq!(epoch.state, EpochState::Active);
        assert!(epoch.is_fully_confirmed());
    }

    #[test]
    fn epoch_retire() {
        let mut epoch = Epoch::new(0, test_config());
        for id in 1..=3 {
            epoch.confirm_node(id);
        }
        epoch.retire();
        assert_eq!(epoch.state, EpochState::Retired);
    }

    #[test]
    fn epoch_manager_initial_state() {
        let mgr = EpochManager::new(test_config());
        assert!(mgr.is_stable());
        assert_eq!(mgr.current_id(), 0);
    }

    #[test]
    fn epoch_manager_transition() {
        let mut mgr = EpochManager::new(test_config());
        assert!(mgr.is_stable());

        // Add a node → new epoch
        let mut new_config = test_config();
        new_config.add_node(4);
        let new_id = mgr.begin_transition(new_config);
        assert_eq!(new_id, 1);
        assert!(!mgr.is_stable()); // Preparing state

        // Confirm all nodes
        for id in 1..=4 {
            mgr.confirm_node(id);
        }
        assert!(mgr.is_stable());
        assert_eq!(mgr.history_len(), 1);
    }

    #[test]
    fn share_commitment_roundtrip() {
        let commitment = EpochManager::commit_share(0, 1, 42);
        assert!(EpochManager::verify_commitment(0, 1, 42, &commitment));
        assert!(!EpochManager::verify_commitment(0, 1, 43, &commitment));
    }
}
