//! jesse_llss: Leveled Linear Secret Sharing with JesseQ ZK engine.
//!
//! Bridges the gap between high-speed Boolean proofs (JesseQ) and dynamic
//! membership math (LLSS) for MPC clusters. The crate acts as a high-level
//! orchestrator that:
//!
//! - Manages cluster **Epochs** (membership configurations)
//! - Optimizes circuits via a **ShareAssigner** that inserts level-upgrade gates
//! - Executes non-linear gates through the **JesseQ Engine** (VOLE-based ZKPs)
//! - Handles server joins, removals, and key rotations as **state changes**
//!   with ZK-proven linear transitions
//!
//! # Architecture
//!
//! ```text
//! ┌────────────────────────────────────────────────┐
//! │  Cluster (high-level API)                      │
//! │  ├─ ClusterManager (join/leave/rotate)         │
//! │  ├─ EpochManager (epoch lifecycle)             │
//! │  └─ ProtocolExecutor (circuit execution)       │
//! ├────────────────────────────────────────────────┤
//! │  ShareAssigner (LLSS optimizer)                │
//! │  ├─ Bristol circuit parser                     │
//! │  ├─ Level analysis & upgrade gate insertion    │
//! │  └─ Cost-model driven assignment               │
//! ├────────────────────────────────────────────────┤
//! │  JesseQ Engine (ZK proof backend)              │
//! │  ├─ VOLE-based designated-verifier ZKPs        │
//! │  ├─ 2-mul-per-gate AND proof                   │
//! │  └─ Batch verification (BLAKE3 hash)           │
//! ├────────────────────────────────────────────────┤
//! │  jesseq-rs primitives / vole / zkp / resharding│
//! └────────────────────────────────────────────────┘
//! ```
//!
//! # Quick Start
//!
//! ```rust,no_run
//! use jesse_llss::{Cluster, NodeAddr, Protocol, Level};
//!
//! # async fn example() -> anyhow::Result<()> {
//! let nodes = vec![
//!     NodeAddr::new(1, "127.0.0.1:9001"),
//!     NodeAddr::new(2, "127.0.0.1:9002"),
//!     NodeAddr::new(3, "127.0.0.1:9003"),
//! ];
//! let mut cluster = Cluster::new(nodes, 1)?;
//!
//! // Add a server — triggers LLSS transition + JesseQ consistency proof
//! cluster.add_node(NodeAddr::new(4, "127.0.0.1:9004")).await?;
//!
//! // Remove a server
//! cluster.remove_node(2).await?;
//!
//! // Rotate keys (epoch bump without membership change)
//! cluster.rotate_keys().await?;
//!
//! // Execute a protocol circuit
//! let result = cluster.execute_protocol(Protocol::SmtpAuth).await?;
//! # Ok(())
//! # }
//! ```

pub mod circuit;
pub mod share_assigner;
pub mod engine;
pub mod epoch;
pub mod manager;
pub mod cluster;
pub mod error;
pub mod transition;

// Re-export the high-level API
pub use cluster::Cluster;
pub use epoch::{Epoch, EpochId, EpochState};
pub use manager::ClusterManager;
pub use engine::JesseQEngine;
pub use share_assigner::{ShareAssigner, SharingLevel, CostModel};
pub use circuit::{BristolCircuit, ExtendedCircuit, Gate, GateKind, WireId};
pub use transition::{TransitionMatrix, TransitionProof};
pub use error::LlssError;

/// Node address combining an ID with a network endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NodeAddr {
    pub id: u64,
    pub addr: String,
}

impl NodeAddr {
    pub fn new(id: u64, addr: &str) -> Self {
        Self {
            id,
            addr: addr.to_string(),
        }
    }
}

/// Protocol definitions for circuit execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// SMTP AUTH login (TLS + password authentication)
    SmtpAuth,
    /// HTTPS GET request (TLS handshake + HTTP)
    HttpsGet,
    /// AES-128 encryption block
    Aes128,
    /// SHA-256 hash computation
    Sha256,
    /// Custom Bristol format circuit from a file path
    Custom(String),
}

/// Sharing level in the LLSS hierarchy.
///
/// Determines how secret shares are represented and which operations
/// are "free" (no interaction) vs. require communication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Level {
    /// Additive sharing — additions are free, multiplications cost
    Additive,
    /// Boolean (replicated) sharing — XOR is free, AND costs
    Boolean,
    /// Blinded/masked sharing — for the transition between levels
    Blinded,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_addr_construction() {
        let addr = NodeAddr::new(1, "127.0.0.1:9001");
        assert_eq!(addr.id, 1);
        assert_eq!(addr.addr, "127.0.0.1:9001");
    }

    #[test]
    fn protocol_variants() {
        let p = Protocol::SmtpAuth;
        assert_eq!(p, Protocol::SmtpAuth);
        let custom = Protocol::Custom("aes_128.bristol".to_string());
        assert_ne!(custom, Protocol::Aes128);
    }

    #[test]
    fn level_equality() {
        assert_eq!(Level::Additive, Level::Additive);
        assert_ne!(Level::Boolean, Level::Additive);
    }
}
