//! Authenticated values for ZK proofs.
//!
//! Two flavors:
//! - `AuthBool`: authenticated bit over GF(2^128), value in LSB of Block
//! - `AuthArith`: authenticated Fp61 element with (value, mac) pair
//!
//! Corresponds to EMP-toolkit's IT-MAC authenticated values.

use jesseq_primitives::block::Block;
use jesseq_primitives::fp::{add_mod, mult_mod, sub_mod, neg_mod};

/// Authenticated boolean value.
///
/// The value is embedded in the LSB of the tag block.
/// - Prover holds: `(value, mac)` where `mac = key + value * delta`
/// - Verifier holds: `(key, delta)` where key XOR check holds
///
/// Corresponds to EMP's authenticated bit from `ZKBoolCircExec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthBool {
    /// The tag block. LSB = the authenticated bit value (on prover side).
    /// On verifier side, this holds the key.
    pub tag: Block,
}

impl AuthBool {
    pub fn new(tag: Block) -> Self {
        Self { tag }
    }

    /// Extract the authenticated bit value (LSB of tag).
    pub fn value(&self) -> bool {
        self.tag.lsb()
    }

    /// Get the MAC/key block (with LSB cleared for clean comparison).
    pub fn mac_block(&self) -> Block {
        self.tag.clear_lsb()
    }
}

/// Authenticated arithmetic value over Fp61.
///
/// Packs `(value, mac)` where `mac = key + value * delta` mod PR.
///
/// Corresponds to EMP's `__uint128_t` encoding in `ZKFpExec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthArith {
    pub value: u64,
    pub mac: u64,
}

impl AuthArith {
    pub fn new(value: u64, mac: u64) -> Self {
        Self { value, mac }
    }

    /// Add two authenticated values.
    ///
    /// `(a + b, mac_a + mac_b)` — linear operation, no interaction.
    pub fn add(self, other: Self) -> Self {
        Self {
            value: add_mod(self.value, other.value),
            mac: add_mod(self.mac, other.mac),
        }
    }

    /// Subtract two authenticated values.
    pub fn sub(self, other: Self) -> Self {
        Self {
            value: sub_mod(self.value, other.value),
            mac: sub_mod(self.mac, other.mac),
        }
    }

    /// Multiply by a public constant.
    ///
    /// `(c * a, c * mac_a)` — linear operation, no interaction.
    pub fn mul_const(self, c: u64) -> Self {
        Self {
            value: mult_mod(self.value, c),
            mac: mult_mod(self.mac, c),
        }
    }

    /// Add a public constant (prover side only).
    ///
    /// `(a + c, mac_a + c * delta)` — but prover doesn't know delta,
    /// so only the value changes; the MAC adjustment happens elsewhere.
    pub fn add_const_prover(self, c: u64) -> Self {
        Self {
            value: add_mod(self.value, c),
            mac: self.mac,
        }
    }

    /// Add a public constant (verifier side).
    ///
    /// Adjusts the key: `key_new = key + c * delta`.
    pub fn add_const_verifier(self, c: u64, delta: u64) -> Self {
        Self {
            value: self.value,
            mac: add_mod(self.mac, mult_mod(c, delta)),
        }
    }

    /// Negate the authenticated value.
    pub fn negate(self) -> Self {
        Self {
            value: neg_mod(self.value),
            mac: neg_mod(self.mac),
        }
    }

    /// Pack into u128 (EMP layout: value in high 64, mac in low 64).
    pub fn to_packed(self) -> u128 {
        ((self.value as u128) << 64) | (self.mac as u128)
    }

    /// Unpack from u128.
    pub fn from_packed(packed: u128) -> Self {
        Self {
            value: (packed >> 64) as u64,
            mac: packed as u64,
        }
    }
}

impl std::ops::Add for AuthArith {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        AuthArith::add(self, rhs)
    }
}

impl std::ops::Sub for AuthArith {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        AuthArith::sub(self, rhs)
    }
}

impl std::ops::Neg for AuthArith {
    type Output = Self;
    fn neg(self) -> Self {
        self.negate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_bool_value() {
        let b = AuthBool::new(Block::make(0x1234, 0x5679)); // LSB = 1
        assert!(b.value());
        let b2 = AuthBool::new(Block::make(0x1234, 0x5678)); // LSB = 0
        assert!(!b2.value());
    }

    #[test]
    fn auth_arith_add() {
        let a = AuthArith::new(10, 20);
        let b = AuthArith::new(30, 40);
        let c = a.add(b);
        assert_eq!(c.value, 40);
        assert_eq!(c.mac, 60);
    }

    #[test]
    fn auth_arith_mul_const() {
        let a = AuthArith::new(5, 10);
        let c = a.mul_const(3);
        assert_eq!(c.value, 15);
        assert_eq!(c.mac, 30);
    }

    #[test]
    fn auth_arith_pack_roundtrip() {
        let a = AuthArith::new(42, 99);
        let packed = a.to_packed();
        let b = AuthArith::from_packed(packed);
        assert_eq!(a, b);
    }
}
