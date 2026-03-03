pub mod auth;
pub mod gates;
pub mod proof;
pub mod prover;
pub mod verifier;
pub mod batch;

pub use auth::{AuthBool, AuthArith};
pub use gates::{xor_gate, add_gate, not_gate};
pub use prover::ZkProver;
pub use verifier::ZkVerifier;
