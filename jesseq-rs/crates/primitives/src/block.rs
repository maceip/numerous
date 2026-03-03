//! 128-bit block type replacing EMP-toolkit's `block` / `__m128i`.
//!
//! Provides the fundamental 128-bit unit used across the entire protocol:
//! - VOLE correlations store keys/MACs as blocks
//! - Authenticated bits embed the value in the LSB of a block
//! - AES-based PRG operates on blocks
//!
//! Designed to be compatible with swanky's `scuttlebutt::Block`.

use std::ops::{BitAnd, BitOr, BitXor, BitXorAssign};

/// A 128-bit block, the fundamental unit for cryptographic operations.
///
/// Layout: `[hi: u64 || lo: u64]` stored as a single `u128`.
/// This mirrors EMP-toolkit's `block` type backed by `__m128i`.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct Block(pub u128);

impl Block {
    pub const ZERO: Block = Block(0);
    pub const ONES: Block = Block(u128::MAX);

    /// Construct from high and low 64-bit halves.
    #[inline]
    pub fn make(hi: u64, lo: u64) -> Self {
        Block(((hi as u128) << 64) | (lo as u128))
    }

    /// Low 64 bits.
    #[inline]
    pub fn lo64(self) -> u64 {
        self.0 as u64
    }

    /// High 64 bits.
    #[inline]
    pub fn hi64(self) -> u64 {
        (self.0 >> 64) as u64
    }

    /// Least significant bit (used for authenticated bit value).
    #[inline]
    pub fn lsb(self) -> bool {
        (self.0 & 1) != 0
    }

    /// Set the LSB to 1.
    #[inline]
    pub fn set_lsb(self) -> Self {
        Block(self.0 | 1)
    }

    /// Clear the LSB to 0.
    #[inline]
    pub fn clear_lsb(self) -> Self {
        Block(self.0 & !1u128)
    }

    /// Convert to u128.
    #[inline]
    pub fn as_u128(self) -> u128 {
        self.0
    }

    /// Convert from u128.
    #[inline]
    pub fn from_u128(v: u128) -> Self {
        Block(v)
    }

    /// Convert to a byte array (little-endian).
    #[inline]
    pub fn to_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }

    /// Convert from a byte array (little-endian).
    #[inline]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Block(u128::from_le_bytes(bytes))
    }

    /// Byte-level representation for AES and hashing.
    #[inline]
    pub fn as_byte_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self as *const Block as *const u8, 16) }
    }
}

impl BitXor for Block {
    type Output = Self;
    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        Block(self.0 ^ rhs.0)
    }
}

impl BitXorAssign for Block {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl BitAnd for Block {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Block(self.0 & rhs.0)
    }
}

impl BitOr for Block {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Block(self.0 | rhs.0)
    }
}

impl std::fmt::Debug for Block {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Block(0x{:032x})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make_and_halves() {
        let b = Block::make(0xDEADBEEF, 0xCAFEBABE);
        assert_eq!(b.hi64(), 0xDEADBEEF);
        assert_eq!(b.lo64(), 0xCAFEBABE);
    }

    #[test]
    fn lsb_operations() {
        let b = Block::make(0, 0);
        assert!(!b.lsb());
        assert!(b.set_lsb().lsb());
        let b2 = Block::make(0, 3);
        assert!(b2.lsb());
        assert!(!b2.clear_lsb().lsb());
    }

    #[test]
    fn xor_identity() {
        let a = Block::make(1, 2);
        assert_eq!(a ^ Block::ZERO, a);
        assert_eq!(a ^ a, Block::ZERO);
    }

    #[test]
    fn byte_roundtrip() {
        let b = Block::make(0x1234567890ABCDEF, 0xFEDCBA0987654321);
        let bytes = b.to_bytes();
        let b2 = Block::from_bytes(bytes);
        assert_eq!(b, b2);
    }
}
