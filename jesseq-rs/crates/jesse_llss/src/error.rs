//! Error types for the jesse_llss crate.

use thiserror::Error;

#[derive(Error, Debug)]
pub enum LlssError {
    #[error("circuit parse error: {0}")]
    CircuitParse(String),

    #[error("invalid circuit: {0}")]
    InvalidCircuit(String),

    #[error("share assignment failed: {0}")]
    ShareAssignment(String),

    #[error("epoch transition failed: {0}")]
    EpochTransition(String),

    #[error("node {0} not found in cluster")]
    NodeNotFound(u64),

    #[error("node {0} already exists in cluster")]
    NodeAlreadyExists(u64),

    #[error("cluster too small: need at least {min} nodes, have {have}")]
    ClusterTooSmall { min: usize, have: usize },

    #[error("threshold {threshold} incompatible with {nodes} nodes")]
    ThresholdError { threshold: usize, nodes: usize },

    #[error("transition matrix dimension mismatch: expected {expected}x{expected}, got {got_rows}x{got_cols}")]
    MatrixDimensionMismatch {
        expected: usize,
        got_rows: usize,
        got_cols: usize,
    },

    #[error("consistency proof verification failed for node {node_id}")]
    ProofVerificationFailed { node_id: u64 },

    #[error("epoch mismatch: expected {expected}, got {got}")]
    EpochMismatch { expected: u64, got: u64 },

    #[error("protocol execution failed: {0}")]
    ProtocolExecution(String),

    #[error("engine error: {0}")]
    Engine(String),

    #[error("network error: {0}")]
    Network(String),
}
