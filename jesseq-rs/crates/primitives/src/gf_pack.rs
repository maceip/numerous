//! GaloisFieldPacking: pack 128 boolean values into one GF(2^128) element.
//!
//! Corresponds to EMP-toolkit's `GaloisFieldPacking` class used in
//! `OSTriple::andgate_correctness_check_manage`.
//!
//! Extracts the LSB from each of 128 blocks and packs them into
//! a single F128b element for batch verification.

use crate::block::Block;
use crate::field::F128b;

/// Pack the LSBs of 128 blocks into a single GF(2^128) element.
///
/// Used in AND-gate correctness checking: packs 128 authenticated
/// bit values into one field element for the universal hash check.
pub struct GaloisFieldPacking;

impl GaloisFieldPacking {
    /// Pack LSBs of exactly 128 blocks into an F128b element.
    ///
    /// Bit `i` of the result is the LSB of `blocks[i]`.
    pub fn pack(blocks: &[Block]) -> F128b {
        assert!(blocks.len() <= 128);
        let mut result = 0u128;
        for (i, block) in blocks.iter().enumerate() {
            if block.lsb() {
                result |= 1u128 << i;
            }
        }
        F128b::from_u128(result)
    }

    /// Extract the choice bits from a COT correlation.
    ///
    /// Given 128 blocks with choice bits in LSB, produce the
    /// combined choice vector as a single F128b.
    pub fn extract_choice_bits(blocks: &[Block; 128]) -> F128b {
        Self::pack(blocks.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_all_zeros() {
        let blocks = vec![Block::ZERO; 128];
        assert_eq!(GaloisFieldPacking::pack(&blocks), F128b::ZERO);
    }

    #[test]
    fn pack_all_ones() {
        let blocks = vec![Block::from_u128(1); 128]; // LSB = 1
        assert_eq!(GaloisFieldPacking::pack(&blocks), F128b::from_u128(u128::MAX));
    }

    #[test]
    fn pack_single_bit() {
        let mut blocks = vec![Block::ZERO; 128];
        blocks[5] = Block::from_u128(1);
        assert_eq!(GaloisFieldPacking::pack(&blocks), F128b::from_u128(1 << 5));
    }
}
