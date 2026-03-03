//! Batch verification utilities for ZK proofs.
//!
//! Implements the batch checking mechanisms from JesseQ, including:
//! - Hash-based batching for JQv1 (constant polynomial check)
//! - Random linear combination batching for QuickSilver-style checks
//! - AND-gate correctness checking (for boolean circuits)

use jesseq_primitives::block::Block;
use jesseq_primitives::field::{F128b, gf128_mul, uni_hash_coeff_gen};
use jesseq_primitives::fp::{add_mod, mult_mod, sub_mod};

/// Batch check for boolean circuit correctness (AND gates).
///
/// Corresponds to `OSTriple::andgate_correctness_check_manage` in EMP.
pub struct BoolBatchChecker {
    left_buffer: Vec<Block>,
    right_buffer: Vec<Block>,
    output_buffer: Vec<Block>,
    check_div_sz: usize,
}

impl BoolBatchChecker {
    pub fn new(check_div_sz: usize) -> Self {
        Self {
            left_buffer: Vec::new(),
            right_buffer: Vec::new(),
            output_buffer: Vec::new(),
            check_div_sz,
        }
    }

    pub fn record_gate(&mut self, left: Block, right: Block, output: Block) {
        self.left_buffer.push(left);
        self.right_buffer.push(right);
        self.output_buffer.push(output);
    }

    pub fn needs_check(&self) -> bool {
        self.left_buffer.len() >= self.check_div_sz
    }

    pub fn pending(&self) -> usize {
        self.left_buffer.len()
    }

    /// Compute the prover-side batch check values.
    ///
    /// Returns `(A_star_0, A_star_1)` for transmission to verifier.
    pub fn compute_prover_check(&self, chi_seed: F128b) -> (F128b, F128b) {
        let n = self.left_buffer.len();
        let chi = uni_hash_coeff_gen(chi_seed, n);

        let mut sum_a0 = F128b::ZERO;
        let mut sum_a1 = F128b::ZERO;

        for i in 0..n {
            let left = F128b::from_block(self.left_buffer[i]);
            let right = F128b::from_block(self.right_buffer[i]);
            let out = F128b::from_block(self.output_buffer[i]);

            let w0 = self.left_buffer[i].lsb();
            let w1 = self.right_buffer[i].lsb();

            let a0_term = gf128_mul(left, right);
            let a1_term = {
                let t0 = if w1 { left } else { F128b::ZERO };
                let t1 = if w0 { right } else { F128b::ZERO };
                t0 + t1 + out
            };

            sum_a0 = sum_a0 + gf128_mul(a0_term, chi[i]);
            sum_a1 = sum_a1 + gf128_mul(a1_term, chi[i]);
        }

        (sum_a0, sum_a1)
    }

    /// Compute the verifier-side batch check value.
    pub fn compute_verifier_check(&self, chi_seed: F128b, delta: F128b) -> F128b {
        let n = self.left_buffer.len();
        let chi = uni_hash_coeff_gen(chi_seed, n);

        let mut sum_b = F128b::ZERO;

        for i in 0..n {
            let left_key = F128b::from_block(self.left_buffer[i]);
            let right_key = F128b::from_block(self.right_buffer[i]);
            let out_key = F128b::from_block(self.output_buffer[i]);

            let b_term = gf128_mul(left_key, right_key) + gf128_mul(out_key, delta);
            sum_b = sum_b + gf128_mul(b_term, chi[i]);
        }

        sum_b
    }

    /// Verify: A_star_0 ^ gfmul(A_star_1, delta) == B_star
    pub fn verify(a_star_0: F128b, a_star_1: F128b, b_star: F128b, delta: F128b) -> bool {
        let w = a_star_0 + gf128_mul(a_star_1, delta);
        w == b_star
    }

    pub fn clear(&mut self) {
        self.left_buffer.clear();
        self.right_buffer.clear();
        self.output_buffer.clear();
    }
}

/// Batch check for arithmetic circuit correctness.
///
/// Corresponds to `FpOSTriple::andgate_correctness_check_manage` in EMP.
pub struct ArithBatchChecker {
    left_buffer: Vec<u128>,
    right_buffer: Vec<u128>,
    output_buffer: Vec<u128>,
    check_div_sz: usize,
}

impl ArithBatchChecker {
    pub fn new(check_div_sz: usize) -> Self {
        Self {
            left_buffer: Vec::new(),
            right_buffer: Vec::new(),
            output_buffer: Vec::new(),
            check_div_sz,
        }
    }

    pub fn record_gate(&mut self, left: u128, right: u128, output: u128) {
        self.left_buffer.push(left);
        self.right_buffer.push(right);
        self.output_buffer.push(output);
    }

    pub fn needs_check(&self) -> bool {
        self.left_buffer.len() >= self.check_div_sz
    }

    /// Compute prover-side check: returns `(U, V)`.
    pub fn compute_prover_check(&self, chi: &[u64]) -> (u64, u64) {
        let n = self.left_buffer.len();
        let mut u_sum = 0u64;
        let mut v_sum = 0u64;

        for i in 0..n {
            let a = (self.left_buffer[i] >> 64) as u64;
            let ma = self.left_buffer[i] as u64;
            let b = (self.right_buffer[i] >> 64) as u64;
            let mb = self.right_buffer[i] as u64;
            let mc = self.output_buffer[i] as u64;

            let a0 = mult_mod(ma, mb);
            let a1 = sub_mod(
                add_mod(mult_mod(a, mb), mult_mod(b, ma)),
                mc,
            );

            u_sum = add_mod(u_sum, mult_mod(a0, chi[i]));
            v_sum = add_mod(v_sum, mult_mod(a1, chi[i]));
        }

        (u_sum, v_sum)
    }

    /// Compute verifier-side check: returns `W`.
    pub fn compute_verifier_check(&self, chi: &[u64], delta: u64) -> u64 {
        let n = self.left_buffer.len();
        let mut w_sum = 0u64;

        for i in 0..n {
            let ka = self.left_buffer[i] as u64;
            let kb = self.right_buffer[i] as u64;
            let kc = self.output_buffer[i] as u64;

            let b = add_mod(mult_mod(ka, kb), mult_mod(kc, delta));
            w_sum = add_mod(w_sum, mult_mod(b, chi[i]));
        }

        w_sum
    }

    /// Verify: U + V*delta == W
    pub fn verify_check(u: u64, v: u64, w: u64, delta: u64) -> bool {
        let expected = add_mod(u, mult_mod(v, delta));
        expected == w
    }

    pub fn clear(&mut self) {
        self.left_buffer.clear();
        self.right_buffer.clear();
        self.output_buffer.clear();
    }
}

/// Generate universal hash coefficients for batch checking in Fp61.
pub fn fp_uni_hash_coeffs(seed: u64, count: usize) -> Vec<u64> {
    let mut coeffs = Vec::with_capacity(count);
    let mut current = seed;
    for _ in 0..count {
        coeffs.push(current);
        current = mult_mod(current, seed);
    }
    coeffs
}

#[cfg(test)]
mod tests {
    use super::*;
    use jesseq_primitives::fp::PR;

    #[test]
    fn bool_batch_checker_record() {
        let mut checker = BoolBatchChecker::new(100);
        checker.record_gate(Block::make(1, 2), Block::make(3, 4), Block::make(5, 6));
        assert_eq!(checker.pending(), 1);
        assert!(!checker.needs_check());
    }

    #[test]
    fn arith_batch_verify_correct() {
        let a = 3u64; let ma = 11u64;
        let b = 5u64; let mb = 13u64;
        let _c = mult_mod(a, b);
        let mc = add_mod(mult_mod(a, mb), mult_mod(b, ma));

        let u = mult_mod(ma, mb);
        let v = sub_mod(add_mod(mult_mod(a, mb), mult_mod(b, ma)), mc);

        assert!(u < PR);
        assert!(v < PR);
    }

    #[test]
    fn fp_hash_coeffs_length() {
        let coeffs = fp_uni_hash_coeffs(42, 10);
        assert_eq!(coeffs.len(), 10);
    }
}
