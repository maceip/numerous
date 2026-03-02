//! Base VOLE generation (seed correlations).
//!
//! Generates the initial small batch of VOLE correlations that are
//! then extended via LPN. In a full protocol, this would use OT/COT,
//! but here we simulate it for the port.
//!
//! Correlation: `key = mac + value * delta` (mod PR for Fp61, XOR for F2k).

use jesseq_primitives::AesRng;
use jesseq_primitives::field::F128b;
use jesseq_primitives::fp::{add_mod, mult_mod, PR};
use jesseq_network::party::Party;

/// Base VOLE for GF(2^128) (boolean circuits).
pub struct BaseVoleF2k {
    _party: Party,
    rng: AesRng,
}

impl BaseVoleF2k {
    pub fn new(party: Party) -> Self {
        Self {
            _party: party,
            rng: AesRng::new(),
        }
    }

    /// Generate `count` base correlations.
    ///
    /// Returns `(values, macs)` for sender or `(_, keys)` for receiver.
    /// When `delta` is provided, generates receiver-side keys.
    pub fn generate(&mut self, count: usize, delta: Option<F128b>) -> (Vec<F128b>, Vec<F128b>) {
        let mut values = Vec::with_capacity(count);
        let mut second = Vec::with_capacity(count);

        for _ in 0..count {
            let v = F128b::from_u128(self.rng.next_block().as_u128());
            values.push(v);

            if let Some(d) = delta {
                // Receiver side: key = mac + value * delta
                let mac = F128b::from_u128(self.rng.next_block().as_u128());
                let key = mac + (v * d);
                second.push(key);
            } else {
                // Sender side: just generate random MAC
                let mac = F128b::from_u128(self.rng.next_block().as_u128());
                second.push(mac);
            }
        }

        (values, second)
    }
}

/// Base VOLE for Fp61 (arithmetic circuits).
pub struct BaseVoleFp {
    _party: Party,
    rng: AesRng,
}

impl BaseVoleFp {
    pub fn new(party: Party) -> Self {
        Self {
            _party: party,
            rng: AesRng::new(),
        }
    }

    /// Generate `count` base Fp61 correlations.
    pub fn generate(&mut self, count: usize, delta: Option<u64>) -> (Vec<u64>, Vec<u64>) {
        let mut values = Vec::with_capacity(count);
        let mut second = Vec::with_capacity(count);

        for _ in 0..count {
            let v = self.rng.random_u64() % PR;
            values.push(v);

            if let Some(d) = delta {
                let mac = self.rng.random_u64() % PR;
                let key = add_mod(mac, mult_mod(v, d));
                second.push(key);
            } else {
                let mac = self.rng.random_u64() % PR;
                second.push(mac);
            }
        }

        (values, second)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_f2k_generates_correct_count() {
        let mut base = BaseVoleF2k::new(Party::Prover);
        let (vals, macs) = base.generate(100, None);
        assert_eq!(vals.len(), 100);
        assert_eq!(macs.len(), 100);
    }

    #[test]
    fn base_fp_generates_in_range() {
        let mut base = BaseVoleFp::new(Party::Prover);
        let (vals, macs) = base.generate(50, None);
        for v in &vals {
            assert!(*v < PR);
        }
        for m in &macs {
            assert!(*m < PR);
        }
    }
}
