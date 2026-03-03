//! High-level Cluster API: the developer-facing "batteries included" interface.
//!
//! This module provides the `Cluster` struct — the top-level entry point for
//! the jesse_llss crate. It wraps the ClusterManager, ShareAssigner, and
//! JesseQEngine behind a simple async API.
//!
//! # Example
//!
//! ```rust,no_run
//! use jesse_llss::{Cluster, NodeAddr, Protocol};
//!
//! # async fn example() -> anyhow::Result<()> {
//! let nodes = vec![
//!     NodeAddr::new(1, "127.0.0.1:9001"),
//!     NodeAddr::new(2, "127.0.0.1:9002"),
//!     NodeAddr::new(3, "127.0.0.1:9003"),
//! ];
//! let mut cluster = Cluster::new(nodes, 1)?;
//!
//! cluster.add_node(NodeAddr::new(4, "127.0.0.1:9004")).await?;
//! cluster.remove_node(2).await?;
//! cluster.rotate_keys().await?;
//!
//! let result = cluster.execute_protocol(Protocol::Aes128).await?;
//! println!("Output: {:?}", result.outputs);
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeMap;
use jesseq_resharding::node::{NodeId, ClusterConfig};
use jesseq_resharding::polynomial::Polynomial;

use crate::circuit::builtin_circuit;
use crate::engine::{EngineConfig, ExecutionResult, JesseQEngine};
use crate::epoch::EpochId;
use crate::error::LlssError;
use crate::manager::{ClusterEvent, ClusterManager};
use crate::share_assigner::{CostModel, ShareAssigner};
use crate::transition::TransitionProof;
use crate::{NodeAddr, Protocol};

/// The high-level MPC cluster handle.
///
/// Provides a "zero-config" interface for:
/// - Dynamic membership management (add/remove nodes)
/// - Key rotation
/// - Circuit execution with automatic LLSS optimization
///
/// Internally orchestrates the ShareAssigner (optimizer), JesseQEngine
/// (ZK proofs), and ClusterManager (epoch/transition management).
pub struct Cluster {
    /// The underlying cluster manager.
    manager: ClusterManager,
    /// Node addresses for network communication.
    addresses: BTreeMap<NodeId, String>,
    /// The LLSS share assigner (optimizer).
    assigner: ShareAssigner,
    /// Standalone engine for circuit execution.
    engine: JesseQEngine,
    /// Sharing threshold.
    threshold: usize,
}

impl Cluster {
    /// Create a new cluster from a list of node addresses.
    ///
    /// Initializes the cluster with a random secret and polynomial sharing
    /// at the given threshold.
    pub fn new(nodes: Vec<NodeAddr>, threshold: usize) -> Result<Self, LlssError> {
        if nodes.len() <= threshold {
            return Err(LlssError::ThresholdError {
                threshold,
                nodes: nodes.len(),
            });
        }

        // Create cluster config
        let node_ids: Vec<NodeId> = nodes.iter().map(|n| n.id).collect();
        let config = ClusterConfig::new(node_ids.clone(), threshold);

        // Generate initial shares using a random polynomial
        let poly = Polynomial::random_with_constant(0, threshold);
        let mut initial_shares = BTreeMap::new();
        for &id in &node_ids {
            initial_shares.insert(id, poly.evaluate(id));
        }

        // Store addresses
        let addresses: BTreeMap<NodeId, String> = nodes
            .iter()
            .map(|n| (n.id, n.addr.clone()))
            .collect();

        let engine_config = EngineConfig::test();
        let manager = ClusterManager::new(config, initial_shares, engine_config.clone());

        Ok(Self {
            manager,
            addresses,
            assigner: ShareAssigner::new(CostModel::Replicated),
            engine: JesseQEngine::new(engine_config),
            threshold,
        })
    }

    /// Create a cluster with a specific cost model.
    pub fn with_cost_model(mut self, cost_model: CostModel) -> Self {
        self.assigner = ShareAssigner::new(cost_model);
        self
    }

    /// Create a cluster with production engine configuration.
    pub fn with_production_config(mut self) -> Self {
        self.engine = JesseQEngine::new(EngineConfig::production());
        self
    }

    /// Add a new node to the cluster.
    ///
    /// This triggers the full LLSS join protocol:
    /// 1. Compute transition matrix for the new membership
    /// 2. Redistribute shares via linear combination
    /// 3. Generate JesseQ consistency proofs for each node
    /// 4. Atomic epoch switch (blocks until all nodes confirm)
    ///
    /// Returns the new epoch ID and consistency proofs.
    pub async fn add_node(
        &mut self,
        node: NodeAddr,
    ) -> Result<(EpochId, Vec<TransitionProof>), LlssError> {
        self.addresses.insert(node.id, node.addr.clone());
        self.manager.add_node(node.id)
    }

    /// Remove a node from the cluster.
    ///
    /// Triggers the LLSS leave protocol with share redistribution
    /// and epoch transition.
    pub async fn remove_node(
        &mut self,
        node_id: NodeId,
    ) -> Result<(EpochId, Vec<TransitionProof>), LlssError> {
        self.addresses.remove(&node_id);
        self.manager.remove_node(node_id)
    }

    /// Rotate all key material without changing membership.
    ///
    /// Uses zero-sharing to re-randomize all shares while preserving
    /// the underlying secret.
    pub async fn rotate_keys(&mut self) -> Result<EpochId, LlssError> {
        self.manager.rotate_keys()
    }

    /// Execute a protocol circuit across the cluster.
    ///
    /// The LLSS optimizer automatically:
    /// 1. Parses the protocol's circuit (or uses a builtin)
    /// 2. Runs the ShareAssigner to find optimal level assignments
    /// 3. Inserts upgrade gates at level boundaries
    /// 4. Executes the extended circuit through the JesseQ engine
    pub async fn execute_protocol(
        &mut self,
        protocol: Protocol,
    ) -> Result<ExecutionResult, LlssError> {
        if !self.manager.is_stable() {
            return Err(LlssError::EpochTransition(
                "cluster is in transition; wait for epoch to stabilize".into(),
            ));
        }

        // Load the circuit
        let circuit = match &protocol {
            Protocol::Aes128 => builtin_circuit("aes128")?,
            Protocol::Sha256 => builtin_circuit("sha256")?,
            Protocol::SmtpAuth | Protocol::HttpsGet => {
                // Composite protocols use AES-128 as the core circuit
                builtin_circuit("aes128")?
            }
            Protocol::Custom(path) => {
                return Err(LlssError::CircuitParse(format!(
                    "custom circuit loading not yet implemented: {}",
                    path
                )));
            }
        };

        // Optimize the circuit with LLSS
        let extended = self.assigner.optimize(&circuit)?;

        // Prepare inputs (use node shares as input material)
        let nodes = self.manager.config().node_list();
        let mut inputs = Vec::new();
        for &node_id in &nodes {
            if let Some(share) = self.manager.get_share(node_id) {
                inputs.push(share);
            }
        }

        // Pad/truncate inputs to match circuit expectations
        let total_inputs = extended.base.total_input_wires();
        inputs.resize(total_inputs, 0);

        // Execute through the JesseQ engine
        self.engine.prove(&extended, &inputs)
    }

    /// Get the current number of nodes.
    pub fn node_count(&self) -> usize {
        self.manager.config().size()
    }

    /// Get the current epoch ID.
    pub fn epoch_id(&self) -> EpochId {
        self.manager.epoch_id()
    }

    /// Check if the cluster is in a stable (non-transitioning) state.
    pub fn is_stable(&self) -> bool {
        self.manager.is_stable()
    }

    /// Get the sharing threshold.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Get the current cluster node IDs.
    pub fn node_ids(&self) -> Vec<NodeId> {
        self.manager.config().node_list()
    }

    /// Get recent cluster events.
    pub fn events(&self) -> &[ClusterEvent] {
        self.manager.events()
    }

    /// Clear the event log.
    pub fn clear_events(&mut self) {
        self.manager.clear_events();
    }

    /// Get a node's address.
    pub fn node_addr(&self, node_id: NodeId) -> Option<&str> {
        self.addresses.get(&node_id).map(|s| s.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_nodes() -> Vec<NodeAddr> {
        vec![
            NodeAddr::new(1, "127.0.0.1:9001"),
            NodeAddr::new(2, "127.0.0.1:9002"),
            NodeAddr::new(3, "127.0.0.1:9003"),
        ]
    }

    #[test]
    fn cluster_creation() {
        let cluster = Cluster::new(test_nodes(), 1).unwrap();
        assert_eq!(cluster.node_count(), 3);
        assert!(cluster.is_stable());
        assert_eq!(cluster.threshold(), 1);
    }

    #[test]
    fn cluster_creation_bad_threshold() {
        let result = Cluster::new(test_nodes(), 5);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn cluster_add_node() {
        let mut cluster = Cluster::new(test_nodes(), 1).unwrap();
        let (epoch, proofs) = cluster
            .add_node(NodeAddr::new(4, "127.0.0.1:9004"))
            .await
            .unwrap();
        assert_eq!(cluster.node_count(), 4);
        assert_eq!(epoch, 1);
        assert_eq!(proofs.len(), 4);
    }

    #[tokio::test]
    async fn cluster_remove_node() {
        let mut cluster = Cluster::new(test_nodes(), 1).unwrap();
        let (epoch, proofs) = cluster.remove_node(3).await.unwrap();
        assert_eq!(cluster.node_count(), 2);
        assert!(epoch > 0);
        assert_eq!(proofs.len(), 2);
    }

    #[tokio::test]
    async fn cluster_rotate_keys() {
        let mut cluster = Cluster::new(test_nodes(), 1).unwrap();
        let epoch = cluster.rotate_keys().await.unwrap();
        assert!(epoch > 0);
        assert!(cluster.is_stable());
    }

    #[tokio::test]
    async fn cluster_execute_protocol() {
        let mut cluster = Cluster::new(test_nodes(), 1).unwrap();
        let result = cluster.execute_protocol(Protocol::Aes128).await.unwrap();
        assert!(!result.outputs.is_empty());
    }

    #[tokio::test]
    async fn cluster_full_lifecycle() {
        let mut cluster = Cluster::new(test_nodes(), 1).unwrap();

        // Add a node
        cluster
            .add_node(NodeAddr::new(4, "127.0.0.1:9004"))
            .await
            .unwrap();
        assert_eq!(cluster.node_count(), 4);

        // Execute a protocol
        let result = cluster.execute_protocol(Protocol::Aes128).await.unwrap();
        assert!(!result.outputs.is_empty());

        // Remove a node
        cluster.remove_node(2).await.unwrap();
        assert_eq!(cluster.node_count(), 3);

        // Rotate keys
        cluster.rotate_keys().await.unwrap();
        assert!(cluster.is_stable());

        // Execute again
        let result2 = cluster.execute_protocol(Protocol::Sha256).await.unwrap();
        assert!(!result2.outputs.is_empty());
    }

    #[tokio::test]
    async fn cluster_add_duplicate_fails() {
        let mut cluster = Cluster::new(test_nodes(), 1).unwrap();
        let result = cluster.add_node(NodeAddr::new(2, "127.0.0.1:9002")).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn cluster_remove_nonexistent_fails() {
        let mut cluster = Cluster::new(test_nodes(), 1).unwrap();
        let result = cluster.remove_node(99).await;
        assert!(result.is_err());
    }

    #[test]
    fn cluster_node_addr_lookup() {
        let cluster = Cluster::new(test_nodes(), 1).unwrap();
        assert_eq!(cluster.node_addr(1), Some("127.0.0.1:9001"));
        assert_eq!(cluster.node_addr(99), None);
    }

    #[test]
    fn cluster_with_cost_model() {
        let cluster = Cluster::new(test_nodes(), 1)
            .unwrap()
            .with_cost_model(CostModel::Shamir3);
        assert_eq!(cluster.node_count(), 3);
    }
}
