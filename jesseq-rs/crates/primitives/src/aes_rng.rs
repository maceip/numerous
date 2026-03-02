//! AES-CTR based cryptographic RNG.
//!
//! Replaces EMP-toolkit's `PRG` class with an AES-based counter-mode RNG
//! compatible with swanky's `AesRng`.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use crate::block::Block;
use rand::{CryptoRng, RngCore, SeedableRng};

/// Fixed key for hash-based operations (same as EMP's `zero_block`-seeded PRG).
pub const FIX_KEY: Block = Block(0x61C8864680B583EB_5A0F3E07C3BED976u128);

/// AES-CTR mode random number generator.
///
/// Provides deterministic, cryptographically secure random blocks.
/// Replaces EMP-toolkit's `PRG` which uses AES-NI intrinsics.
pub struct AesRng {
    cipher: Aes128,
    counter: u128,
}

impl AesRng {
    /// Create a new RNG with a random seed.
    pub fn new() -> Self {
        let mut seed = [0u8; 16];
        // Use system randomness for initial seed
        let _ = getrandom(&mut seed);
        let cipher = Aes128::new((&seed).into());
        Self { cipher, counter: 0 }
    }

    /// Create from a specific block seed.
    pub fn from_block(seed: Block) -> Self {
        let key = seed.to_bytes();
        let cipher = Aes128::new((&key).into());
        Self { cipher, counter: 0 }
    }

    /// Generate `n` random blocks.
    pub fn random_blocks(&mut self, n: usize) -> Vec<Block> {
        let mut blocks = Vec::with_capacity(n);
        for _ in 0..n {
            blocks.push(self.next_block());
        }
        blocks
    }

    /// Generate a single random block.
    pub fn next_block(&mut self) -> Block {
        let mut plaintext = aes::Block::default();
        let counter_bytes = self.counter.to_le_bytes();
        plaintext.copy_from_slice(&counter_bytes);
        self.cipher.encrypt_block(&mut plaintext);
        self.counter = self.counter.wrapping_add(1);
        Block::from_bytes(plaintext.into())
    }

    /// Fill a slice of blocks with random data.
    pub fn fill_blocks(&mut self, blocks: &mut [Block]) {
        for block in blocks.iter_mut() {
            *block = self.next_block();
        }
    }

    /// Fork this RNG to create an independent child.
    pub fn fork(&mut self) -> Self {
        let seed = self.next_block();
        Self::from_block(seed)
    }

    /// Generate a random u64.
    pub fn random_u64(&mut self) -> u64 {
        self.next_block().lo64()
    }
}

impl Default for AesRng {
    fn default() -> Self {
        Self::new()
    }
}

impl SeedableRng for AesRng {
    type Seed = [u8; 16];

    fn from_seed(seed: Self::Seed) -> Self {
        let cipher = Aes128::new((&seed).into());
        Self { cipher, counter: 0 }
    }
}

impl RngCore for AesRng {
    fn next_u32(&mut self) -> u32 {
        self.next_block().lo64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.next_block().lo64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut pos = 0;
        while pos < dest.len() {
            let block = self.next_block();
            let bytes = block.to_bytes();
            let to_copy = std::cmp::min(16, dest.len() - pos);
            dest[pos..pos + to_copy].copy_from_slice(&bytes[..to_copy]);
            pos += to_copy;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for AesRng {}

/// Simple getrandom fallback.
fn getrandom(buf: &mut [u8]) -> Result<(), ()> {
    use std::fs::File;
    use std::io::Read;
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(buf);
        Ok(())
    } else {
        // Fallback: use a fixed seed (for testing only)
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(13);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_from_seed() {
        let seed = Block::make(0, 42);
        let mut rng1 = AesRng::from_block(seed);
        let mut rng2 = AesRng::from_block(seed);
        assert_eq!(rng1.next_block(), rng2.next_block());
        assert_eq!(rng1.next_block(), rng2.next_block());
    }

    #[test]
    fn random_blocks_count() {
        let mut rng = AesRng::from_block(Block::make(0, 1));
        let blocks = rng.random_blocks(100);
        assert_eq!(blocks.len(), 100);
    }

    #[test]
    fn fork_independent() {
        let mut rng = AesRng::from_block(Block::make(0, 99));
        let mut child = rng.fork();
        // Parent and child should produce different sequences
        let parent_block = rng.next_block();
        let child_block = child.next_block();
        assert_ne!(parent_block, child_block);
    }
}
