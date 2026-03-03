//! Node and cluster configuration for resharding.

use std::collections::BTreeSet;

/// Unique node identifier in the MPC cluster.
pub type NodeId = u64;

/// Configuration of the MPC cluster.
///
/// Tracks which nodes are active and the sharing threshold.
#[derive(Clone, Debug)]
pub struct ClusterConfig {
    /// Set of active node IDs.
    pub nodes: BTreeSet<NodeId>,
    /// Threshold for secret sharing (degree of polynomial).
    pub threshold: usize,
}

impl ClusterConfig {
    /// Create a new cluster with the given nodes and threshold.
    pub fn new(nodes: Vec<NodeId>, threshold: usize) -> Self {
        Self {
            nodes: nodes.into_iter().collect(),
            threshold,
        }
    }

    /// Number of active nodes.
    pub fn size(&self) -> usize {
        self.nodes.len()
    }

    /// Add a new node to the cluster.
    pub fn add_node(&mut self, id: NodeId) -> bool {
        self.nodes.insert(id)
    }

    /// Remove a node from the cluster.
    pub fn remove_node(&mut self, id: NodeId) -> bool {
        self.nodes.remove(&id)
    }

    /// Check if a node is in the cluster.
    pub fn contains(&self, id: NodeId) -> bool {
        self.nodes.contains(&id)
    }

    /// Get nodes as a sorted vector.
    pub fn node_list(&self) -> Vec<NodeId> {
        self.nodes.iter().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_add_remove() {
        let mut config = ClusterConfig::new(vec![1, 2, 3], 1);
        assert_eq!(config.size(), 3);

        config.add_node(4);
        assert_eq!(config.size(), 4);
        assert!(config.contains(4));

        config.remove_node(2);
        assert_eq!(config.size(), 3);
        assert!(!config.contains(2));
    }

    #[test]
    fn cluster_node_list_sorted() {
        let config = ClusterConfig::new(vec![3, 1, 2], 1);
        assert_eq!(config.node_list(), vec![1, 2, 3]);
    }
}
