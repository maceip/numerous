//! Mersenne prime field Fp61 (p = 2^61 - 1).
//!
//! Implements the arithmetic field used for JesseQ's arithmetic circuit ZK proofs.
//! All values are reduced modulo PR = 2^61 - 1.
//!
//! Corresponds to EMP-toolkit's `mod`/`mult_mod` functions in `emp-zk-arith`.

/// The Mersenne prime p = 2^61 - 1.
pub const PR: u64 = (1u64 << 61) - 1;

/// A type alias for clarity when documenting Fp61 usage.
pub type Fp61 = u64;

/// Reduce a 64-bit value modulo PR using the Mersenne trick.
///
/// For Mersenne primes p = 2^k - 1: `x mod p = (x >> k) + (x & p)`,
/// with a final correction if the result >= p.
#[inline]
pub fn mod_reduce(x: u64) -> u64 {
    let r = (x >> 61) + (x & PR);
    if r >= PR { r - PR } else { r }
}

/// Reduce a 128-bit value modulo PR.
#[inline]
pub fn mod_reduce_128(x: u128) -> u64 {
    let hi = (x >> 61) as u64;
    let lo = (x as u64) & PR;
    let r = hi.wrapping_add(lo);
    // May need a second round
    let r2 = (r >> 61) + (r & PR);
    if r2 >= PR { (r2 - PR) as u64 } else { r2 as u64 }
}

/// Addition modulo PR.
#[inline]
pub fn add_mod(a: u64, b: u64) -> u64 {
    let r = a + b;
    if r >= PR { r - PR } else { r }
}

/// Subtraction modulo PR.
#[inline]
pub fn sub_mod(a: u64, b: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        PR - b + a
    }
}

/// Multiplication modulo PR using 128-bit intermediate.
///
/// Uses the Mersenne prime structure: `(a*b) mod (2^61-1)`.
#[inline]
pub fn mult_mod(a: u64, b: u64) -> u64 {
    let product = (a as u128) * (b as u128);
    mod_reduce_128(product)
}

/// Negation modulo PR.
#[inline]
pub fn neg_mod(a: u64) -> u64 {
    if a == 0 { 0 } else { PR - a }
}

/// Authenticated value in Fp61.
///
/// Packs (value, mac) into a single u128:
///   - High 64 bits: value
///   - Low 64 bits: mac
///
/// Mirrors EMP's `__uint128_t` encoding where `val = x >> 64`, `mac = x & mask`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthFp {
    pub value: u64,
    pub mac: u64,
}

impl AuthFp {
    pub fn new(value: u64, mac: u64) -> Self {
        Self {
            value: mod_reduce(value),
            mac: mod_reduce(mac),
        }
    }

    /// Pack into u128 (EMP-compatible layout).
    pub fn pack(self) -> u128 {
        ((self.value as u128) << 64) | (self.mac as u128)
    }

    /// Unpack from u128.
    pub fn unpack(packed: u128) -> Self {
        Self {
            value: (packed >> 64) as u64,
            mac: packed as u64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mersenne_prime_value() {
        assert_eq!(PR, (1u64 << 61) - 1);
    }

    #[test]
    fn add_mod_basic() {
        assert_eq!(add_mod(1, 2), 3);
        assert_eq!(add_mod(PR - 1, 1), 0); // wrap around
        assert_eq!(add_mod(PR - 1, 2), 1);
    }

    #[test]
    fn sub_mod_basic() {
        assert_eq!(sub_mod(5, 3), 2);
        assert_eq!(sub_mod(0, 1), PR - 1); // underflow wraps
        assert_eq!(sub_mod(3, 3), 0);
    }

    #[test]
    fn mult_mod_basic() {
        assert_eq!(mult_mod(2, 3), 6);
        assert_eq!(mult_mod(1, PR - 1), PR - 1);
        assert_eq!(mult_mod(0, 12345), 0);
    }

    #[test]
    fn neg_mod_basic() {
        assert_eq!(neg_mod(0), 0);
        assert_eq!(add_mod(5, neg_mod(5)), 0);
    }

    #[test]
    fn auth_fp_pack_unpack() {
        let a = AuthFp::new(42, 99);
        let packed = a.pack();
        let b = AuthFp::unpack(packed);
        assert_eq!(a, b);
    }
}
