//! ZK Verifier implementation.
//!
//! Corresponds to EMP-toolkit's `ZKVerifier` and `ZKFpExecVer` classes.
//! The verifier holds the global MAC key `delta` and verifies proofs
//! from the prover.

use crate::auth::{AuthBool, AuthArith};
use crate::gates;
use crate::proof::{LinearBatchProof, BoolPolyProof};
use jesseq_primitives::block::Block;
use jesseq_primitives::fp::{add_mod, mult_mod, sub_mod, PR};
use jesseq_primitives::{AesRng, F128b};
use jesseq_vole::receiver::VoleReceiver;
use jesseq_vole::f2k::VoleReceiverF2k;

/// ZK Verifier for arithmetic circuits over Fp61.
pub struct ZkVerifier {
    pub vole: VoleReceiver,
    pub delta: u64,
    pub pub_mac: u64,
    pub gate_id: u64,
    eval_buffer: Vec<u64>,
    rng: AesRng,
}

impl ZkVerifier {
    pub fn new(mut vole: VoleReceiver) -> Self {
        let delta = vole.delta;
        vole.setup();
        Self {
            vole,
            delta,
            pub_mac: 0,
            gate_id: 0,
            eval_buffer: Vec::new(),
            rng: AesRng::new(),
        }
    }

    /// Accept an authenticated input from the prover.
    pub fn accept_input(&mut self, d: u64) -> AuthArith {
        let key = self.vole.extend_one();
        let adjusted = add_mod(key, mult_mod(d, self.delta));
        AuthArith::new(0, adjusted)
    }

    /// Accept a batch of authenticated inputs.
    pub fn accept_inputs(&mut self, diffs: &[u64]) -> Vec<AuthArith> {
        let keys = self.vole.extend(diffs.len());
        keys.iter()
            .zip(diffs.iter())
            .map(|(&k, &d)| {
                let adjusted = add_mod(k, mult_mod(d, self.delta));
                AuthArith::new(0, adjusted)
            })
            .collect()
    }

    pub fn add_gate(&self, a: AuthArith, b: AuthArith) -> AuthArith {
        gates::add_gate(a, b)
    }

    pub fn mul_const_gate(&self, a: AuthArith, c: u64) -> AuthArith {
        gates::mul_const_gate(a, c)
    }

    /// Record the expected evaluation for a linear gate.
    pub fn verify_linear_gate(
        &mut self,
        key_a: AuthArith,
        key_b: AuthArith,
        key_output: AuthArith,
    ) {
        let eval = sub_mod(add_mod(key_a.mac, key_b.mac), key_output.mac);
        self.eval_buffer.push(eval);
        self.gate_id += 1;
    }

    /// Verify the batch proof from the prover.
    pub fn check_batch_proof(&mut self, proof: &LinearBatchProof) -> bool {
        let result = proof.verify(&self.eval_buffer);
        self.eval_buffer.clear();
        result
    }

    /// Verify an output wire: open the MAC and check.
    pub fn verify_output(&self, value: u64, mac: u64, key: u64) -> bool {
        let expected = add_mod(mac, mult_mod(value, self.delta));
        expected == key
    }

    pub fn get_random_mask(&mut self) -> u64 {
        self.vole.extend_one()
    }

    pub fn random_challenge(&mut self) -> u64 {
        self.rng.random_u64() % PR
    }
}

/// ZK Verifier for boolean circuits over GF(2^128).
pub struct ZkVerifierBool {
    pub vole: VoleReceiverF2k,
    pub delta: F128b,
    pub zdelta: Block,
    pub gate_id: u64,
    pub poly_proof: BoolPolyProof,
    pub pub_label: [Block; 2],
    _rng: AesRng,
}

impl ZkVerifierBool {
    pub fn new(mut vole: VoleReceiverF2k) -> Self {
        let delta = vole.delta;
        let delta_block = delta.to_block();
        let zdelta = delta_block ^ Block::make(0, 1);

        let mut rng = AesRng::from_block(jesseq_primitives::aes_rng::FIX_KEY);
        let blocks = rng.random_blocks(2);
        let mask = Block::make(0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE);
        let mut pub_label = [blocks[0] & mask, blocks[1] & mask];
        pub_label[1] = pub_label[1] ^ zdelta;

        vole.setup();
        Self {
            vole,
            delta,
            zdelta,
            gate_id: 0,
            poly_proof: BoolPolyProof::new(1_000_000),
            pub_label,
            _rng: AesRng::new(),
        }
    }

    pub fn accept_bit(&mut self, correction: bool) -> AuthBool {
        let key = self.vole.extend_one();
        let key_block = Block::from_u128(key.as_u128());
        let delta_block = self.delta.to_block();
        let adjusted = if correction {
            key_block ^ delta_block
        } else {
            key_block
        };
        AuthBool::new(adjusted.clear_lsb())
    }

    pub fn xor_gate(&self, a: AuthBool, b: AuthBool) -> AuthBool {
        gates::xor_gate(a, b)
    }

    pub fn not_gate(&self, a: AuthBool) -> AuthBool {
        AuthBool::new(a.tag ^ self.zdelta)
    }

    pub fn verify_output(&self, value: bool, key: Block, mac_from_prover: Block) -> bool {
        let delta_block = self.delta.to_block();
        let expected = if value {
            mac_from_prover ^ delta_block
        } else {
            mac_from_prover
        };
        expected.clear_lsb() == key.clear_lsb()
    }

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
    fn verifier_accepts_input() {
        let vole = VoleReceiver::new(test_params());
        let mut verifier = ZkVerifier::new(vole);
        let auth = verifier.accept_input(42);
        assert_eq!(auth.value, 0);
    }

    #[test]
    fn verifier_add_gate() {
        let vole = VoleReceiver::new(test_params());
        let mut verifier = ZkVerifier::new(vole);
        let a = verifier.accept_input(10);
        let b = verifier.accept_input(20);
        let c = verifier.add_gate(a, b);
        assert_eq!(c.mac, add_mod(a.mac, b.mac));
    }
}
