//! ZK Prover implementation.
//!
//! Corresponds to EMP-toolkit's `ZKProver` and `ZKFpExecPrv` classes.
//! The prover holds authenticated values (value, MAC) and generates
//! proofs of correct computation.

use crate::auth::{AuthBool, AuthArith};
use crate::gates;
use crate::proof::{LinearProofEntry, LinearBatchProof, BoolPolyProof};
use jesseq_primitives::block::Block;
use jesseq_primitives::fp::{add_mod, sub_mod, PR};
use jesseq_primitives::AesRng;
use jesseq_vole::sender::VoleSender;
use jesseq_vole::f2k::VoleSenderF2k;

/// ZK Prover for arithmetic circuits over Fp61.
///
/// Manages the prover side of the VOLE-based ZK proof protocol.
/// Generates authenticated values and linear consistency proofs.
pub struct ZkProver {
    /// VOLE sender for generating (value, MAC) pairs.
    pub vole: VoleSender,
    /// Public MAC constant.
    pub pub_mac: u64,
    /// Running gate counter.
    pub gate_id: u64,
    /// Buffered proof entries for batch submission.
    proof_buffer: Vec<LinearProofEntry>,
    /// RNG for challenges and blinding.
    _rng: AesRng,
}

impl ZkProver {
    pub fn new(mut vole: VoleSender) -> Self {
        vole.setup();
        Self {
            vole,
            pub_mac: 0,
            gate_id: 0,
            proof_buffer: Vec::new(),
            _rng: AesRng::new(),
        }
    }

    /// Authenticate an input value.
    ///
    /// Consumes a VOLE correlation `(u, m)` and adjusts it to authenticate
    /// the actual value `w`: sends `d = w - u` to verifier.
    ///
    /// Returns `(authenticated_value, difference_to_send)`.
    pub fn authenticate_input(&mut self, value: u64) -> (AuthArith, u64) {
        let (u, m) = self.vole.extend_one();
        let d = sub_mod(value % PR, u % PR);
        let auth = AuthArith::new(value % PR, m);
        (auth, d)
    }

    /// Compute an ADD gate locally.
    pub fn add_gate(&self, a: AuthArith, b: AuthArith) -> AuthArith {
        gates::add_gate(a, b)
    }

    /// Multiply by a public constant.
    pub fn mul_const_gate(&self, a: AuthArith, c: u64) -> AuthArith {
        gates::mul_const_gate(a, c)
    }

    /// Record a linear gate proof.
    ///
    /// For a linear gate `c = a + b`, the prover computes `a_0` and records it.
    pub fn prove_linear_gate(
        &mut self,
        a: AuthArith,
        b: AuthArith,
        output: AuthArith,
    ) {
        let a0 = sub_mod(add_mod(a.mac, b.mac), output.mac);
        self.proof_buffer.push(LinearProofEntry { a0 });
        self.gate_id += 1;
    }

    /// Flush the proof buffer: produce a batch proof.
    pub fn flush_proofs(&mut self) -> LinearBatchProof {
        let entries = std::mem::take(&mut self.proof_buffer);
        LinearBatchProof::new(entries)
    }

    /// Generate a random mask from VOLE for zero-knowledge.
    pub fn get_random_mask(&mut self) -> (u64, u64) {
        self.vole.extend_one()
    }
}

/// ZK Prover for boolean circuits over GF(2^128).
///
/// Corresponds to EMP-toolkit's `ZKProver` with `ZKBoolCircExecPrv`.
pub struct ZkProverBool {
    pub vole: VoleSenderF2k,
    pub gate_id: u64,
    pub poly_proof: BoolPolyProof,
    pub pub_label: [Block; 2],
    _rng: AesRng,
}

impl ZkProverBool {
    pub fn new(mut vole: VoleSenderF2k) -> Self {
        // Generate public labels from fixed key
        let mut rng = AesRng::from_block(jesseq_primitives::aes_rng::FIX_KEY);
        let blocks = rng.random_blocks(2);
        let mask = Block::make(0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE);
        let pub_label = [blocks[0] & mask, blocks[1] & mask];

        vole.setup();
        Self {
            vole,
            gate_id: 0,
            poly_proof: BoolPolyProof::new(1_000_000),
            pub_label,
            _rng: AesRng::new(),
        }
    }

    /// Authenticate a boolean input.
    ///
    /// Returns `(authenticated_bit, correction_to_send)`.
    pub fn authenticate_bit(&mut self, value: bool) -> (AuthBool, bool) {
        let (u, m) = self.vole.extend_one();
        let u_block = Block::from_u128(u.as_u128());
        let u_bit = u_block.lsb();
        let correction = value ^ u_bit;

        let mut tag = Block::from_u128(m.as_u128());
        if value {
            tag = tag.set_lsb();
        } else {
            tag = tag.clear_lsb();
        }

        (AuthBool::new(tag), correction)
    }

    /// XOR gate (free gate).
    pub fn xor_gate(&self, a: AuthBool, b: AuthBool) -> AuthBool {
        gates::xor_gate(a, b)
    }

    /// NOT gate.
    pub fn not_gate(&self, a: AuthBool) -> AuthBool {
        let one = Block::make(0, 1);
        gates::not_gate(a, one)
    }

    /// Get public label for a constant.
    pub fn public_label(&self, value: bool) -> AuthBool {
        AuthBool::new(self.pub_label[value as usize])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jesseq_vole::params;

    fn test_params() -> params::LpnParameters {
        params::LpnParameters {
            n: 200,
            t: 10,
            k: 50,
            log_bin_sz: 4,
            n_pre: 100,
            t_pre: 5,
            k_pre: 20,
            log_bin_sz_pre: 3,
        }
    }

    #[test]
    fn prover_authenticates_input() {
        let vole = VoleSender::new(test_params());
        let mut prover = ZkProver::new(vole);

        let (auth, d) = prover.authenticate_input(42);
        assert_eq!(auth.value, 42);
        assert!(d < PR);
    }

    #[test]
    fn prover_add_gate() {
        let vole = VoleSender::new(test_params());
        let mut prover = ZkProver::new(vole);

        let (a, _) = prover.authenticate_input(10);
        let (b, _) = prover.authenticate_input(20);
        let c = prover.add_gate(a, b);
        assert_eq!(c.value, 30);
    }

    #[test]
    fn prover_flush_proofs() {
        let vole = VoleSender::new(test_params());
        let mut prover = ZkProver::new(vole);

        let (a, _) = prover.authenticate_input(10);
        let (b, _) = prover.authenticate_input(20);
        let c = prover.add_gate(a, b);
        prover.prove_linear_gate(a, b, c);

        let proof = prover.flush_proofs();
        assert_eq!(proof.entries.len(), 1);
    }
}
