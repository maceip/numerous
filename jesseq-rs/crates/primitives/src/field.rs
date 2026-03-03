//! Galois field arithmetic over GF(2^128) and GF(2^64).
//!
//! Replaces EMP-toolkit's `gfmul` and related intrinsics with pure-Rust
//! carry-less multiplication and Barrett reduction.
//!
//! Irreducible polynomial for GF(2^128): x^128 + x^7 + x^2 + x + 1
//! Irreducible polynomial for GF(2^64):  x^64 + x^4 + x^3 + x + 1

use crate::block::Block;
use std::ops::{Add, Mul};

/// Element of GF(2^128), stored as a Block.
///
/// Replaces EMP-toolkit's implicit `block`-as-field-element usage.
/// Compatible with swanky's `F128b`.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
#[repr(transparent)]
pub struct F128b(pub Block);

impl F128b {
    pub const ZERO: F128b = F128b(Block::ZERO);
    pub const ONE: F128b = F128b(Block(1));

    #[inline]
    pub fn from_u128(v: u128) -> Self {
        F128b(Block::from_u128(v))
    }

    #[inline]
    pub fn as_u128(self) -> u128 {
        self.0.as_u128()
    }

    #[inline]
    pub fn from_block(b: Block) -> Self {
        F128b(b)
    }

    #[inline]
    pub fn to_block(self) -> Block {
        self.0
    }
}

impl Add for F128b {
    type Output = Self;
    /// Addition in GF(2^128) is XOR.
    #[inline]
    fn add(self, rhs: Self) -> Self {
        F128b(self.0 ^ rhs.0)
    }
}

impl Mul for F128b {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        gf128_mul(self, rhs)
    }
}

/// Carry-less multiplication in GF(2^128) with Barrett reduction.
///
/// Replaces EMP-toolkit's `gfmul` intrinsic.
/// Uses the irreducible polynomial x^128 + x^7 + x^2 + x + 1.
pub fn gf128_mul(a: F128b, b: F128b) -> F128b {
    let a_val = a.as_u128();
    let b_val = b.as_u128();

    // Schoolbook carry-less multiplication producing 256-bit result
    let (lo, hi) = clmul_128(a_val, b_val);

    // Barrett reduction mod x^128 + x^7 + x^2 + x + 1
    let reduced = reduce_gf128(lo, hi);
    F128b::from_u128(reduced)
}

/// Carry-less multiplication of two 128-bit values, returning (lo128, hi128).
fn clmul_128(a: u128, b: u128) -> (u128, u128) {
    let a_lo = a as u64;
    let a_hi = (a >> 64) as u64;
    let b_lo = b as u64;
    let b_hi = (b >> 64) as u64;

    let ll = clmul_64(a_lo, b_lo);
    let hh = clmul_64(a_hi, b_hi);
    let mid = clmul_64(a_lo ^ a_hi, b_lo ^ b_hi) ^ ll ^ hh;

    let result_lo = ll ^ (mid << 64);
    let result_hi = hh ^ (mid >> 64);

    // Handle carry from the shift
    let carry = if (mid << 64) > result_lo.wrapping_sub(ll) && ll > result_lo {
        // XOR doesn't carry, so this is actually fine for GF(2) arithmetic
        0u128
    } else {
        0u128
    };

    (result_lo, result_hi ^ carry)
}

/// Carry-less multiplication of two 64-bit values, returning 128-bit result.
fn clmul_64(a: u64, b: u64) -> u128 {
    let mut result = 0u128;
    for i in 0..64 {
        if (b >> i) & 1 == 1 {
            result ^= (a as u128) << i;
        }
    }
    result
}

/// Barrett reduction modulo x^128 + x^7 + x^2 + x + 1.
fn reduce_gf128(lo: u128, hi: u128) -> u128 {
    // Reduce the high 128 bits
    let mut result = lo;

    // For each bit set in hi, we need to reduce x^(128+i) mod the polynomial.
    // x^128 = x^7 + x^2 + x + 1 (mod poly)
    // So x^(128+i) = x^(7+i) + x^(2+i) + x^(1+i) + x^i
    let r = hi;
    result ^= r << 7; // May overflow, handle the carry
    result ^= r << 2;
    result ^= r << 1;
    result ^= r;

    // Handle bits that overflowed from the shifts
    let overflow_7 = hi >> (128 - 7);
    let overflow_2 = hi >> (128 - 2);
    let overflow_1 = hi >> (128 - 1);

    // These overflows need further reduction
    if overflow_7 != 0 || overflow_2 != 0 || overflow_1 != 0 {
        let extra = overflow_7 | overflow_2 | overflow_1;
        result ^= extra;
        result ^= extra << 7;
        result ^= extra << 2;
        result ^= extra << 1;
    }

    result
}

/// Element of GF(2^64) for reduced security parameter.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct F64b(pub u64);

impl F64b {
    pub const ZERO: F64b = F64b(0);
    pub const ONE: F64b = F64b(1);

    #[inline]
    pub fn from_u64(v: u64) -> Self {
        F64b(v)
    }

    #[inline]
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl Add for F64b {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        F64b(self.0 ^ rhs.0)
    }
}

impl Mul for F64b {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        gf64_mul(self, rhs)
    }
}

/// Carry-less multiplication in GF(2^64) with reduction.
///
/// Irreducible polynomial: x^64 + x^4 + x^3 + x + 1.
pub fn gf64_mul(a: F64b, b: F64b) -> F64b {
    let product = clmul_64(a.0, b.0);
    let lo = product as u64;
    let hi = (product >> 64) as u64;

    // Reduce: x^64 = x^4 + x^3 + x + 1
    let mut result = lo;
    result ^= hi;
    result ^= hi << 1;
    result ^= hi << 3;
    result ^= hi << 4;

    // Handle overflow of hi shifts
    let over_1 = hi >> 63;
    let over_3 = hi >> 61;
    let over_4 = hi >> 60;
    let extra = over_1 | over_3 | over_4;
    result ^= extra;
    result ^= extra << 1;
    result ^= extra << 3;
    result ^= extra << 4;

    F64b(result)
}

/// Generate universal hash coefficients for batch verification.
///
/// Produces `count` powers of a seed element: [seed, seed^2, ..., seed^count].
/// Used in the QuickSilver-style batch checking protocol.
pub fn uni_hash_coeff_gen(seed: F128b, count: usize) -> Vec<F128b> {
    let mut coeffs = Vec::with_capacity(count);
    let mut power = seed;
    for _ in 0..count {
        coeffs.push(power);
        power = gf128_mul(power, seed);
    }
    coeffs
}

/// Inner product of two vectors in GF(2^128).
pub fn vector_inner_product(a: &[F128b], b: &[F128b]) -> F128b {
    assert_eq!(a.len(), b.len());
    let mut sum = F128b::ZERO;
    for i in 0..a.len() {
        sum = sum + gf128_mul(a[i], b[i]);
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf128_mul_identity() {
        let a = F128b::from_u128(0x12345678);
        let one = F128b::ONE;
        assert_eq!(gf128_mul(a, one), a);
    }

    #[test]
    fn gf128_mul_zero() {
        let a = F128b::from_u128(0xDEADBEEF);
        assert_eq!(gf128_mul(a, F128b::ZERO), F128b::ZERO);
    }

    #[test]
    fn gf128_mul_commutative() {
        let a = F128b::from_u128(0x1234);
        let b = F128b::from_u128(0x5678);
        assert_eq!(gf128_mul(a, b), gf128_mul(b, a));
    }

    #[test]
    fn gf64_mul_identity() {
        let a = F64b::from_u64(0xABCDEF);
        let one = F64b::ONE;
        assert_eq!(gf64_mul(a, one), a);
    }

    #[test]
    fn uni_hash_coeff_count() {
        let seed = F128b::from_u128(42);
        let coeffs = uni_hash_coeff_gen(seed, 10);
        assert_eq!(coeffs.len(), 10);
    }

    #[test]
    fn inner_product_zero() {
        let a = vec![F128b::from_u128(1), F128b::from_u128(2)];
        let z = vec![F128b::ZERO, F128b::ZERO];
        assert_eq!(vector_inner_product(&a, &z), F128b::ZERO);
    }
}
