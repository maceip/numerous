//! Party roles in the ZK protocol.

/// The two roles in a two-party ZK protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Party {
    /// Prover (P): holds values and MACs, wants to prove statement.
    Prover,
    /// Verifier (V): holds keys and delta, verifies proofs.
    Verifier,
}

/// Alias for the prover role (EMP-toolkit convention).
pub const ALICE: Party = Party::Prover;
/// Alias for the verifier role (EMP-toolkit convention).
pub const BOB: Party = Party::Verifier;

impl Party {
    /// Get the other party.
    pub fn other(self) -> Self {
        match self {
            Party::Prover => Party::Verifier,
            Party::Verifier => Party::Prover,
        }
    }
}
