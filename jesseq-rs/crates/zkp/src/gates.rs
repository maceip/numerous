//! Gate operations for authenticated values.
//!
//! Implements the linear gate operations from JesseQ:
//! - XOR gate (boolean): free, just XOR the tags
//! - NOT gate (boolean): XOR with zdelta
//! - ADD gate (arithmetic): add values and MACs
//! - MUL_CONST gate (arithmetic): scale by public constant
//!
//! AND gates and multiplication are explicitly excluded per requirements.

use crate::auth::{AuthBool, AuthArith};
use jesseq_primitives::block::Block;

/// XOR gate for authenticated booleans (free gate).
///
/// `out.tag = a.tag XOR b.tag`
///
/// Correctness: if `mac_a = key_a + val_a * delta` and same for b,
/// then `mac_a XOR mac_b = (key_a XOR key_b) + (val_a XOR val_b) * delta`.
pub fn xor_gate(a: AuthBool, b: AuthBool) -> AuthBool {
    AuthBool::new(a.tag ^ b.tag)
}

/// NOT gate for authenticated booleans.
///
/// Requires `zdelta = delta XOR makeBlock(0, 1)` from the verifier.
/// Prover: `out.tag = a.tag XOR makeBlock(0, 1)` (flip value bit)
/// Verifier: `out.key = a.key XOR zdelta` (adjust key)
pub fn not_gate(a: AuthBool, zdelta_or_one: Block) -> AuthBool {
    AuthBool::new(a.tag ^ zdelta_or_one)
}

/// ADD gate for authenticated arithmetic values.
///
/// Purely local: `(a.val + b.val, a.mac + b.mac)`.
pub fn add_gate(a: AuthArith, b: AuthArith) -> AuthArith {
    a.add(b)
}

/// Add a public constant to an authenticated value.
pub fn add_const_gate(a: AuthArith, c: u64) -> AuthArith {
    a.add_const_prover(c)
}

/// Multiply an authenticated value by a public constant.
pub fn mul_const_gate(a: AuthArith, c: u64) -> AuthArith {
    a.mul_const(c)
}

/// Batch XOR: XOR pairwise elements from two slices.
pub fn batch_xor(a: &[AuthBool], b: &[AuthBool]) -> Vec<AuthBool> {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b.iter()).map(|(&x, &y)| xor_gate(x, y)).collect()
}

/// Batch ADD: add pairwise elements from two slices.
pub fn batch_add(a: &[AuthArith], b: &[AuthArith]) -> Vec<AuthArith> {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b.iter()).map(|(&x, &y)| add_gate(x, y)).collect()
}

/// Linear combination: `sum(coeffs[i] * values[i])`.
pub fn linear_combination(values: &[AuthArith], coeffs: &[u64]) -> AuthArith {
    assert_eq!(values.len(), coeffs.len());
    let mut result = AuthArith::new(0, 0);
    for (v, &c) in values.iter().zip(coeffs.iter()) {
        result = result.add(v.mul_const(c));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_gate_self_cancel() {
        let a = AuthBool::new(Block::make(0x1234, 0x5678));
        let result = xor_gate(a, a);
        assert_eq!(result.tag, Block::ZERO);
    }

    #[test]
    fn add_gate_basic() {
        let a = AuthArith::new(10, 20);
        let b = AuthArith::new(30, 40);
        let c = add_gate(a, b);
        assert_eq!(c.value, 40);
        assert_eq!(c.mac, 60);
    }

    #[test]
    fn mul_const_gate_basic() {
        let a = AuthArith::new(5, 10);
        let c = mul_const_gate(a, 3);
        assert_eq!(c.value, 15);
        assert_eq!(c.mac, 30);
    }

    #[test]
    fn linear_combination_basic() {
        let values = vec![
            AuthArith::new(2, 4),
            AuthArith::new(3, 6),
        ];
        let coeffs = vec![5, 7];
        let result = linear_combination(&values, &coeffs);
        // 5*2 + 7*3 = 10 + 21 = 31
        assert_eq!(result.value, 31);
        // 5*4 + 7*6 = 20 + 42 = 62
        assert_eq!(result.mac, 62);
    }
}
