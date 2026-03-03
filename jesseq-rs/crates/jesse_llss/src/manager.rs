//! ClusterManager: handles membership changes as state transitions.
//!
//! This is the core abstraction that replaces manual XOR-based share
//! redistribution with automated Leveled Linear Transitions.
//!
//! When a server joins or leaves:
//! 1. **Linear Level Transition**: Compute a transition matrix to redistribute shares
//! 2. **Consistency Proof**: Each node proves its new share is correct via JesseQ
//! 3. **Atomic Epoch Switch**: Block protocol execution until all nodes confirm

use std::collections::BTreeMap;
use jesseq_primitives::fp::{Fp61, add_mod};
use jesseq_resharding::node::{NodeId, ClusterConfig};
use jesseq_resharding::sharing::ZeroSharing;

use crate::engine::{EngineConfig, JesseQEngine};
use crate::epoch::{EpochManager, EpochId};
use crate::error::LlssError;
use crate::transition::{TransitionMatrix, TransitionProof};

/// Event emitted during cluster management operations.
#[derive(Clone, Debug)]
pub enum ClusterEvent {
    /// A new epoch has been initiated.
    EpochStarted { epoch_id: EpochId },
    /// A node has confirmed the epoch transition.
    NodeConfirmed { node_id: NodeId, epoch_id: EpochId },
    /// The epoch transition is complete (all confirmed).
    EpochActive { epoch_id: EpochId },
    /// Shares have been redistributed.
    SharesRedistributed {
        epoch_id: EpochId,
        affected_nodes: Vec<NodeId>,
    },
    /// A consistency proof was generated/verified.
    ConsistencyProofGenerated {
        node_id: NodeId,
        epoch_id: EpochId,
    },
}

/// The ClusterManager orchestrates membership changes.
///
/// It coordinates between the EpochManager (lifecycle), TransitionMatrix
/// (share math), and JesseQEngine (proofs) to handle joins, departures,
/// and key rotations as atomic state transitions.
pub struct ClusterManager {
    /// Epoch lifecycle manager.
    pub epochs: EpochManager,
    /// ZK proof engine.
    engine: JesseQEngine,
    /// Per-node share state (local simulation — in production, each node
    /// holds only its own share).
    shares: BTreeMap<NodeId, Fp61>,
    /// Sharing threshold.
    threshold: usize,
    /// Event log for observability.
    events: Vec<ClusterEvent>,
}

impl ClusterManager {
    /// Create a new ClusterManager with an initial set of nodes and shares.
    pub fn new(
        config: ClusterConfig,
        initial_shares: BTreeMap<NodeId, Fp61>,
        engine_config: EngineConfig,
    ) -> Self {
        let threshold = config.threshold;
        Self {
            epochs: EpochManager::new(config),
            engine: JesseQEngine::new(engine_config),
            shares: initial_shares,
            threshold,
            events: Vec::new(),
        }
    }

    /// Add a node to the cluster.
    ///
    /// Executes the full LLSS join protocol:
    /// 1. Compute transition matrix (Lagrange coefficients for new node)
    /// 2. Apply matrix to compute new shares
    /// 3. Generate consistency proofs
    /// 4. Begin new epoch and await confirmations
    pub fn add_node(
        &mut self,
        new_node_id: NodeId,
    ) -> Result<(EpochId, Vec<TransitionProof>), LlssError> {
        let current_config = self.epochs.current().config.clone();

        if current_config.contains(new_node_id) {
            return Err(LlssError::NodeAlreadyExists(new_node_id));
        }

        // Compute evaluation points (node IDs serve as polynomial evaluation points)
        let old_nodes = current_config.node_list();
        let old_points: Vec<u64> = old_nodes.clone();
        let new_point = new_node_id;

        // Step 1: Compute transition matrix
        let matrix =
            TransitionMatrix::for_add_node(&old_points, new_point, self.threshold)?;

        // Step 2: Apply the matrix to compute new shares
        let old_shares_vec: Vec<Fp61> = old_nodes.iter().map(|id| self.shares[id]).collect();
        let new_shares_vec = matrix.apply(&old_shares_vec)?;

        // Step 3: Generate zero-sharing for additional randomness
        let zs = ZeroSharing::new(self.threshold);
        let zero_shares = zs.generate(old_nodes.len() + 1);

        // Update shares: old nodes keep theirs + zero-share, new node gets computed share
        let mut new_config = current_config.clone();
        new_config.add_node(new_node_id);
        let all_nodes = new_config.node_list();

        for (i, &node_id) in all_nodes.iter().enumerate() {
            let base_share = new_shares_vec[i];
            let final_share = add_mod(base_share, zero_shares[i]);
            self.shares.insert(node_id, final_share);
        }

        // Step 4: Generate consistency proofs for each node
        let proofs: Vec<TransitionProof> = all_nodes
            .iter()
            .enumerate()
            .map(|(i, &node_id)| {
                let proof = TransitionProof::generate(
                    node_id,
                    self.epochs.current_id() + 1,
                    i,
                    &matrix,
                    &old_shares_vec,
                    new_shares_vec[i],
                );
                self.events.push(ClusterEvent::ConsistencyProofGenerated {
                    node_id,
                    epoch_id: self.epochs.current_id() + 1,
                });
                proof
            })
            .collect();

        // Step 5: Begin new epoch
        let epoch_id = self.epochs.begin_transition(new_config.clone());
        self.events.push(ClusterEvent::EpochStarted { epoch_id });
        self.events.push(ClusterEvent::SharesRedistributed {
            epoch_id,
            affected_nodes: all_nodes.clone(),
        });

        // Auto-confirm all nodes (in production, each node confirms independently)
        for &node_id in &all_nodes {
            let activated = self.epochs.confirm_node(node_id);
            self.events.push(ClusterEvent::NodeConfirmed {
                node_id,
                epoch_id,
            });
            if activated {
                self.events.push(ClusterEvent::EpochActive { epoch_id });
            }
        }

        Ok((epoch_id, proofs))
    }

    /// Remove a node from the cluster.
    ///
    /// Executes the LLSS leave protocol:
    /// 1. Compute transition matrix for share redistribution
    /// 2. Redistribute the departing node's share
    /// 3. Generate consistency proofs
    /// 4. Begin new epoch
    pub fn remove_node(
        &mut self,
        leaving_node_id: NodeId,
    ) -> Result<(EpochId, Vec<TransitionProof>), LlssError> {
        let current_config = self.epochs.current().config.clone();

        if !current_config.contains(leaving_node_id) {
            return Err(LlssError::NodeNotFound(leaving_node_id));
        }

        let old_nodes = current_config.node_list();
        if old_nodes.len() <= self.threshold + 1 {
            return Err(LlssError::ClusterTooSmall {
                min: self.threshold + 2,
                have: old_nodes.len(),
            });
        }

        let leaving_idx = old_nodes
            .iter()
            .position(|&id| id == leaving_node_id)
            .unwrap();
        let old_points: Vec<u64> = old_nodes.clone();

        // Step 1: Compute transition matrix
        let matrix =
            TransitionMatrix::for_remove_node(&old_points, leaving_idx, self.threshold)?;

        // Step 2: Apply the matrix
        let old_shares_vec: Vec<Fp61> = old_nodes.iter().map(|id| self.shares[id]).collect();
        let new_shares_vec = matrix.apply(&old_shares_vec)?;

        // Update shares
        let mut new_config = current_config.clone();
        new_config.remove_node(leaving_node_id);
        self.shares.remove(&leaving_node_id);

        let remaining_nodes = new_config.node_list();
        for (i, &node_id) in remaining_nodes.iter().enumerate() {
            self.shares.insert(node_id, new_shares_vec[i]);
        }

        // Step 3: Generate consistency proofs
        let proofs: Vec<TransitionProof> = remaining_nodes
            .iter()
            .enumerate()
            .map(|(i, &node_id)| {
                TransitionProof::generate(
                    node_id,
                    self.epochs.current_id() + 1,
                    i,
                    &matrix,
                    &old_shares_vec,
                    new_shares_vec[i],
                )
            })
            .collect();

        // Step 4: Begin new epoch
        let epoch_id = self.epochs.begin_transition(new_config.clone());
        self.events.push(ClusterEvent::EpochStarted { epoch_id });
        self.events.push(ClusterEvent::SharesRedistributed {
            epoch_id,
            affected_nodes: remaining_nodes.clone(),
        });

        for &node_id in &remaining_nodes {
            let activated = self.epochs.confirm_node(node_id);
            self.events.push(ClusterEvent::NodeConfirmed {
                node_id,
                epoch_id,
            });
            if activated {
                self.events.push(ClusterEvent::EpochActive { epoch_id });
            }
        }

        Ok((epoch_id, proofs))
    }

    /// Rotate keys without changing membership.
    ///
    /// Each node gets a fresh share of the same secret via zero-sharing.
    pub fn rotate_keys(&mut self) -> Result<EpochId, LlssError> {
        let current_config = self.epochs.current().config.clone();
        let nodes = current_config.node_list();

        // Generate zero-sharing offsets
        let zs = ZeroSharing::new(self.threshold);
        let offsets = zs.generate(nodes.len());

        // Add offsets to current shares
        for (i, &node_id) in nodes.iter().enumerate() {
            let current = self.shares[&node_id];
            let rotated = add_mod(current, offsets[i]);
            self.shares.insert(node_id, rotated);
        }

        // Commit new shares to the epoch
        let new_config = current_config.clone();
        let epoch_id = self.epochs.begin_transition(new_config.clone());

        for &node_id in &nodes {
            let commitment = EpochManager::commit_share(
                epoch_id,
                node_id,
                self.shares[&node_id],
            );
            self.epochs.current.set_commitment(node_id, commitment);
            self.epochs.confirm_node(node_id);
        }

        self.events.push(ClusterEvent::EpochStarted { epoch_id });
        self.events.push(ClusterEvent::EpochActive { epoch_id });

        Ok(epoch_id)
    }

    /// Get the current cluster configuration.
    pub fn config(&self) -> &ClusterConfig {
        &self.epochs.current().config
    }

    /// Get the current epoch ID.
    pub fn epoch_id(&self) -> EpochId {
        self.epochs.current_id()
    }

    /// Check if the cluster is in a stable state.
    pub fn is_stable(&self) -> bool {
        self.epochs.is_stable()
    }

    /// Get a node's current share (for testing/simulation).
    pub fn get_share(&self, node_id: NodeId) -> Option<Fp61> {
        self.shares.get(&node_id).copied()
    }

    /// Get all shares (for testing/simulation).
    pub fn all_shares(&self) -> &BTreeMap<NodeId, Fp61> {
        &self.shares
    }

    /// Get the event log.
    pub fn events(&self) -> &[ClusterEvent] {
        &self.events
    }

    /// Clear the event log.
    pub fn clear_events(&mut self) {
        self.events.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jesseq_resharding::polynomial::Polynomial;

    fn setup_manager() -> ClusterManager {
        // Secret = 42, polynomial f(x) = 42 + 7x
        let poly = Polynomial::new(vec![42, 7]);
        let config = ClusterConfig::new(vec![1, 2, 3], 1);
        let mut shares = BTreeMap::new();
        shares.insert(1, poly.evaluate(1)); // 49
        shares.insert(2, poly.evaluate(2)); // 56
        shares.insert(3, poly.evaluate(3)); // 63

        ClusterManager::new(config, shares, EngineConfig::test())
    }

    #[test]
    fn add_node_updates_state() {
        let mut mgr = setup_manager();
        assert_eq!(mgr.config().size(), 3);
        assert!(mgr.is_stable());

        let (epoch_id, proofs) = mgr.add_node(4).unwrap();
        assert_eq!(mgr.config().size(), 4);
        assert!(mgr.config().contains(4));
        assert!(mgr.is_stable());
        assert_eq!(proofs.len(), 4);
        assert!(epoch_id > 0);
    }

    #[test]
    fn add_existing_node_fails() {
        let mut mgr = setup_manager();
        assert!(mgr.add_node(2).is_err());
    }

    #[test]
    fn remove_node_updates_state() {
        let mut mgr = setup_manager();
        let (epoch_id, proofs) = mgr.remove_node(3).unwrap();
        assert_eq!(mgr.config().size(), 2);
        assert!(!mgr.config().contains(3));
        assert_eq!(proofs.len(), 2);
    }

    #[test]
    fn remove_nonexistent_node_fails() {
        let mut mgr = setup_manager();
        assert!(mgr.remove_node(99).is_err());
    }

    #[test]
    fn remove_below_threshold_fails() {
        let mut mgr = setup_manager();
        mgr.remove_node(3).unwrap();
        // Now only 2 nodes with threshold 1, can't remove more
        assert!(mgr.remove_node(2).is_err());
    }

    #[test]
    fn rotate_keys_preserves_membership() {
        let mut mgr = setup_manager();
        let old_shares: BTreeMap<_, _> = mgr.all_shares().clone();

        let epoch_id = mgr.rotate_keys().unwrap();
        assert!(mgr.is_stable());
        assert_eq!(mgr.config().size(), 3);

        // Shares should have changed (with overwhelming probability)
        let new_shares = mgr.all_shares();
        let any_changed = old_shares
            .iter()
            .any(|(id, old)| new_shares.get(id) != Some(old));
        assert!(any_changed);
    }

    #[test]
    fn epoch_increments_on_changes() {
        let mut mgr = setup_manager();
        assert_eq!(mgr.epoch_id(), 0);

        mgr.add_node(4).unwrap();
        assert_eq!(mgr.epoch_id(), 1);

        mgr.remove_node(4).unwrap();
        assert_eq!(mgr.epoch_id(), 2);

        mgr.rotate_keys().unwrap();
        assert_eq!(mgr.epoch_id(), 3);
    }

    #[test]
    fn events_are_logged() {
        let mut mgr = setup_manager();
        mgr.add_node(4).unwrap();

        let events = mgr.events();
        assert!(!events.is_empty());
        assert!(events
            .iter()
            .any(|e| matches!(e, ClusterEvent::EpochStarted { .. })));
        assert!(events
            .iter()
            .any(|e| matches!(e, ClusterEvent::EpochActive { .. })));
    }

    #[test]
    fn add_then_remove_roundtrip() {
        let mut mgr = setup_manager();
        let initial_size = mgr.config().size();

        mgr.add_node(4).unwrap();
        assert_eq!(mgr.config().size(), initial_size + 1);

        mgr.remove_node(4).unwrap();
        assert_eq!(mgr.config().size(), initial_size);
    }
}
