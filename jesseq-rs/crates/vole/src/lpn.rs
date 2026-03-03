//! LPN (Learning Parity with Noise) extension for VOLE.
//!
//! Extends a small batch of base VOLE correlations into a large batch
//! using the LPN assumption. Each output correlation is a sparse
//! linear combination of `d=10` seed correlations plus noise.
//!
//! Corresponds to the VOLE extension phase of EMP's `SVoleF2k`.

use jesseq_primitives::AesRng;
use jesseq_primitives::field::F128b;
use jesseq_primitives::fp::add_mod;

/// Number of non-zero entries per row of the LPN matrix.
const LPN_D: usize = 10;

/// LPN extension for Fp61 VOLE.
pub struct LpnFp {
    output_size: usize,
    seed_size: usize,
    rng: AesRng,
}

impl LpnFp {
    pub fn new(output_size: usize, seed_size: usize) -> Self {
        Self {
            output_size,
            seed_size,
            rng: AesRng::new(),
        }
    }

    /// Extend sender-side correlations (values, MACs).
    ///
    /// Each output is a sparse combination of `LPN_D` seed entries.
    pub fn extend_sender(&mut self, seed_vals: &[u64], seed_macs: &[u64]) -> (Vec<u64>, Vec<u64>) {
        let n = self.output_size;
        let k = self.seed_size;
        let mut out_vals = Vec::with_capacity(n);
        let mut out_macs = Vec::with_capacity(n);

        for _ in 0..n {
            let mut v = 0u64;
            let mut m = 0u64;
            for _ in 0..LPN_D {
                let idx = (self.rng.random_u64() as usize) % k;
                v = add_mod(v, seed_vals[idx]);
                m = add_mod(m, seed_macs[idx]);
            }
            out_vals.push(v);
            out_macs.push(m);
        }

        (out_vals, out_macs)
    }

    /// Extend receiver-side correlations (keys).
    pub fn extend_receiver(&mut self, seed_keys: &[u64]) -> Vec<u64> {
        let n = self.output_size;
        let k = self.seed_size;
        let mut out_keys = Vec::with_capacity(n);

        for _ in 0..n {
            let mut key = 0u64;
            for _ in 0..LPN_D {
                let idx = (self.rng.random_u64() as usize) % k;
                key = add_mod(key, seed_keys[idx]);
            }
            out_keys.push(key);
        }

        out_keys
    }
}

/// LPN extension for GF(2^128) VOLE.
pub struct LpnF2k {
    output_size: usize,
    seed_size: usize,
    rng: AesRng,
}

impl LpnF2k {
    pub fn new(output_size: usize, seed_size: usize) -> Self {
        Self {
            output_size,
            seed_size,
            rng: AesRng::new(),
        }
    }

    /// Extend sender-side F2k correlations.
    pub fn extend_sender(&mut self, seed_vals: &[F128b], seed_macs: &[F128b]) -> (Vec<F128b>, Vec<F128b>) {
        let n = self.output_size;
        let k = self.seed_size;
        let mut out_vals = Vec::with_capacity(n);
        let mut out_macs = Vec::with_capacity(n);

        for _ in 0..n {
            let mut v = F128b::ZERO;
            let mut m = F128b::ZERO;
            for _ in 0..LPN_D {
                let idx = (self.rng.random_u64() as usize) % k;
                v = v + seed_vals[idx];
                m = m + seed_macs[idx];
            }
            out_vals.push(v);
            out_macs.push(m);
        }

        (out_vals, out_macs)
    }

    /// Extend receiver-side F2k correlations.
    pub fn extend_receiver(&mut self, seed_keys: &[F128b]) -> Vec<F128b> {
        let n = self.output_size;
        let k = self.seed_size;
        let mut out_keys = Vec::with_capacity(n);

        for _ in 0..n {
            let mut key = F128b::ZERO;
            for _ in 0..LPN_D {
                let idx = (self.rng.random_u64() as usize) % k;
                key = key + seed_keys[idx];
            }
            out_keys.push(key);
        }

        out_keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lpn_fp_extend_size() {
        let seed_vals = vec![1u64; 50];
        let seed_macs = vec![2u64; 50];
        let mut lpn = LpnFp::new(200, 50);
        let (vals, macs) = lpn.extend_sender(&seed_vals, &seed_macs);
        assert_eq!(vals.len(), 200);
        assert_eq!(macs.len(), 200);
    }

    #[test]
    fn lpn_f2k_extend_size() {
        let seed_vals = vec![F128b::from_u128(1); 50];
        let seed_macs = vec![F128b::from_u128(2); 50];
        let mut lpn = LpnF2k::new(200, 50);
        let (vals, macs) = lpn.extend_sender(&seed_vals, &seed_macs);
        assert_eq!(vals.len(), 200);
        assert_eq!(macs.len(), 200);
    }
}
