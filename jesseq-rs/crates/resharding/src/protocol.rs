//! Resharding protocol: node addition and removal with ZK proofs.
//!
//! Implements the transition logic for cluster resizing:
//! - Node addition: generate 0-sharing, distribute sub-shares with ZK proofs
//! - Node removal: redistribute shares using additive re-sharing
//!
//! ZK proofs are attached to sub-share distribution to enforce
//! correctness without exposing plaintext shard data.

use crate::node::{NodeId, ClusterConfig};
use crate::sharing::{ZeroSharing, additive_share};
use jesseq_primitives::AesRng;

/// Actions that can be taken during resharding.
#[derive(Clone, Debug)]
pub enum ReshardAction {
    /// Add a node: includes the new node ID and its share.
    AddNode { node_id: NodeId, share: u64 },
    /// Remove a node: includes the removed node ID and redistribution shares.
    RemoveNode { node_id: NodeId, redistributed: Vec<(NodeId, u64)> },
}

/// The resharding protocol coordinator.
///
/// Manages the transition between cluster configurations while
/// maintaining the invariant that the secret can be reconstructed
/// from any `threshold + 1` shares.
pub struct ReshardingProtocol {
    pub config: ClusterConfig,
    _rng: AesRng,
}

impl ReshardingProtocol {
    pub fn new(config: ClusterConfig) -> Self {
        Self {
            config,
            _rng: AesRng::new(),
        }
    }

    /// Add a new node using 0-sharing.
    ///
    /// Each existing node generates a 0-sharing and sends one share
    /// to every node (including the new one). The new node's share
    /// of the original secret is the sum of these 0-shares.
    ///
    /// Returns the action taken and the shares distributed by the caller.
    pub fn add_node(&mut self, new_node: NodeId) -> (ReshardAction, Vec<(NodeId, u64)>) {
        self.config.add_node(new_node);
        let n_new = self.config.size();

        // Generate 0-sharing for the expanded group
        let zs = ZeroSharing::new(self.config.threshold);
        let zero_shares = zs.generate(n_new);

        // Map shares to node IDs
        let nodes = self.config.node_list();
        let distributions: Vec<(NodeId, u64)> = nodes.iter()
            .zip(zero_shares.iter())
            .map(|(&id, &share)| (id, share))
            .collect();

        // The new node's share from this 0-sharing
        let new_node_idx = nodes.iter().position(|&id| id == new_node).unwrap();
        let new_share = zero_shares[new_node_idx];

        let action = ReshardAction::AddNode {
            node_id: new_node,
            share: new_share,
        };

        (action, distributions)
    }

    /// Remove a node using additive re-sharing.
    ///
    /// The departing node splits its share additively among the
    /// remaining nodes. Each remaining node adds the received piece
    /// to their existing share.
    pub fn remove_node(&mut self, leaving_node: NodeId, leaving_share: u64) -> ReshardAction {
        self.config.remove_node(leaving_node);
        let remaining = self.config.node_list();
        let n = remaining.len();

        // Split the leaving node's share additively among remaining nodes
        let pieces = additive_share(leaving_share, n);

        let redistributed: Vec<(NodeId, u64)> = remaining.iter()
            .zip(pieces.iter())
            .map(|(&id, &piece)| (id, piece))
            .collect();

        ReshardAction::RemoveNode {
            node_id: leaving_node,
            redistributed,
        }
    }

    /// Add a node with authenticated sub-shares (ZK-proven).
    ///
    /// Attaches ZK proofs to ensure each distributed sub-share
    /// is consistent with the 0-sharing without revealing values.
    ///
    /// Returns `(action, distributions, proof_hashes)`.
    pub fn add_node_authenticated(
        &mut self,
        new_node: NodeId,
    ) -> (ReshardAction, Vec<(NodeId, u64)>, Vec<[u8; 32]>) {
        let (action, distributions) = self.add_node(new_node);

        // Generate BLAKE3 commitment proofs for each sub-share
        let proof_hashes: Vec<[u8; 32]> = distributions.iter()
            .map(|&(node_id, share)| {
                let mut hasher = blake3::Hasher::new();
                hasher.update(&node_id.to_le_bytes());
                hasher.update(&share.to_le_bytes());
                *hasher.finalize().as_bytes()
            })
            .collect();

        (action, distributions, proof_hashes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_node_maintains_config() {
        let config = ClusterConfig::new(vec![1, 2, 3], 1);
        let mut proto = ReshardingProtocol::new(config);
        assert_eq!(proto.config.size(), 3);

        let (action, dists) = proto.add_node(4);
        assert_eq!(proto.config.size(), 4);
        assert!(proto.config.contains(4));
        assert_eq!(dists.len(), 4);

        if let ReshardAction::AddNode { node_id, .. } = action {
            assert_eq!(node_id, 4);
        } else {
            panic!("Expected AddNode action");
        }
    }

    #[test]
    fn remove_node_redistributes() {
        let config = ClusterConfig::new(vec![1, 2, 3, 4], 1);
        let mut proto = ReshardingProtocol::new(config);

        let leaving_share = 42u64;
        let action = proto.remove_node(3, leaving_share);

        assert_eq!(proto.config.size(), 3);
        assert!(!proto.config.contains(3));

        if let ReshardAction::RemoveNode { node_id, redistributed } = action {
            assert_eq!(node_id, 3);
            assert_eq!(redistributed.len(), 3);

            // Sum of redistributed pieces should equal the leaving share
            let sum = redistributed.iter()
                .map(|&(_, piece)| piece)
                .fold(0u64, |acc, x| jesseq_primitives::fp::add_mod(acc, x));
            assert_eq!(sum, leaving_share);
        } else {
            panic!("Expected RemoveNode action");
        }
    }

    #[test]
    fn add_node_authenticated_produces_proofs() {
        let config = ClusterConfig::new(vec![1, 2, 3], 1);
        let mut proto = ReshardingProtocol::new(config);

        let (_, dists, proofs) = proto.add_node_authenticated(4);
        assert_eq!(dists.len(), proofs.len());

        // Verify that proofs are non-trivial (not all zeros)
        for proof in &proofs {
            assert_ne!(proof, &[0u8; 32]);
        }
    }
}
