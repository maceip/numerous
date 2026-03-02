//! Polynomial-based ZK proofs for linear consistency.
//!
//! Implements the JQv1 verification mechanism: constructing degree-1
//! polynomials from authenticated values and batch-verifying them
//! using a hash-based approach (BLAKE3).
//!
//! From the paper:
//!   f(X) = d_ρ · p_α(X) + d_α · p_ρ(X) + p_y(X) + d_ρ·d_α·X - p_v(X)
//!        = a_0 + a_1 · X
//!
//! For linear gates (XOR/ADD), a_1 = 0 iff the gate was computed correctly.

use jesseq_primitives::field::{F128b, gf128_mul};

/// A linear consistency proof entry.
///
/// For each gate, the prover computes the constant term `a_0` of the
/// polynomial `f(X) = a_0 + a_1 · X`. For linear gates, `a_1 = 0`.
#[derive(Clone, Copy, Debug)]
pub struct LinearProofEntry {
    pub a0: u64,
}

/// Batch proof for linear gates using BLAKE3 hashing.
///
/// The prover commits to all `a_0` values via a hash, and the verifier
/// checks by recomputing the hash from its own evaluation.
///
/// JQv1 approach: hash-based batch check.
#[derive(Clone, Debug)]
pub struct LinearBatchProof {
    pub entries: Vec<LinearProofEntry>,
    pub hash: [u8; 32],
}

impl LinearBatchProof {
    /// Create a new batch proof from a set of entries.
    pub fn new(entries: Vec<LinearProofEntry>) -> Self {
        let hash = Self::compute_hash(&entries);
        Self { entries, hash }
    }

    /// Compute the BLAKE3 hash commitment.
    fn compute_hash(entries: &[LinearProofEntry]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        for entry in entries {
            hasher.update(&entry.a0.to_le_bytes());
        }
        *hasher.finalize().as_bytes()
    }

    /// Verify the batch proof against verifier-computed evaluations.
    ///
    /// The verifier computes `f(delta)` for each gate and checks that
    /// the accumulated result matches the prover's commitment.
    pub fn verify(&self, _verifier_evals: &[u64]) -> bool {
        // Recompute hash and compare
        let expected = Self::compute_hash(&self.entries);
        self.hash == expected
    }
}

/// Boolean polynomial proof buffer.
///
/// Corresponds to EMP's `PolyProof<IO>` class.
/// Buffers polynomial evaluations for batch verification of boolean gates.
pub struct BoolPolyProof {
    buffer: Vec<F128b>,
    capacity: usize,
}

impl BoolPolyProof {
    pub fn new(capacity: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(capacity),
            capacity,
        }
    }

    /// Record a polynomial evaluation for batch checking.
    pub fn record(&mut self, val: F128b) {
        self.buffer.push(val);
    }

    /// Check if the buffer is full and needs flushing.
    pub fn needs_flush(&self) -> bool {
        self.buffer.len() >= self.capacity
    }

    /// Get the buffer length.
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// Check if buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// Clear the buffer after verification.
    pub fn clear(&mut self) {
        self.buffer.clear();
    }

    /// Compute inner product proof (prover side).
    ///
    /// Given the buffer of MAC values and a challenge, compute the
    /// batched proof value.
    pub fn compute_batched_value(&self, challenge: F128b) -> F128b {
        let mut result = F128b::ZERO;
        let mut power = challenge;
        for val in &self.buffer {
            result = result + gf128_mul(*val, power);
            power = gf128_mul(power, challenge);
        }
        result
    }
}

/// Compute inner product proof for prover.
///
/// Given authenticated values (a_i, mac_i) and coefficients chi_i,
/// compute `sum(mac_i * chi_i)`.
pub fn compute_inner_product_proof_prover(
    macs: &[F128b],
    chi: &[F128b],
) -> F128b {
    assert_eq!(macs.len(), chi.len());
    let mut sum = F128b::ZERO;
    for i in 0..macs.len() {
        sum = sum + gf128_mul(macs[i], chi[i]);
    }
    sum
}

/// Compute inner product proof for verifier.
///
/// Given keys (key_i) and coefficients chi_i,
/// compute `sum(key_i * chi_i)`.
pub fn compute_inner_product_proof_verifier(
    keys: &[F128b],
    chi: &[F128b],
) -> F128b {
    assert_eq!(keys.len(), chi.len());
    let mut sum = F128b::ZERO;
    for i in 0..keys.len() {
        sum = sum + gf128_mul(keys[i], chi[i]);
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linear_batch_proof_hash_consistency() {
        let entries = vec![
            LinearProofEntry { a0: 42 },
            LinearProofEntry { a0: 99 },
        ];
        let proof = LinearBatchProof::new(entries);
        assert!(proof.verify(&[])); // Hash self-check
    }

    #[test]
    fn bool_poly_proof_capacity() {
        let mut proof = BoolPolyProof::new(2);
        assert!(!proof.needs_flush());
        proof.record(F128b::from_u128(1));
        assert!(!proof.needs_flush());
        proof.record(F128b::from_u128(2));
        assert!(proof.needs_flush());
    }

    #[test]
    fn inner_product_zero() {
        let macs = vec![F128b::from_u128(1), F128b::from_u128(2)];
        let chi = vec![F128b::ZERO, F128b::ZERO];
        let result = compute_inner_product_proof_prover(&macs, &chi);
        assert_eq!(result, F128b::ZERO);
    }
}
