//! LPN parameters for VOLE extension.
//!
//! Corresponds to EMP-toolkit's `PrimalLPNParameter` and `PrimalLPNParameterF2128`.
//!
//! These parameters control the size and security of the VOLE extension:
//! - `n`: output size (total number of correlations)
//! - `k`: seed size (base VOLE count)
//! - `t`: noise weight (Hamming weight of noise vector)

/// LPN parameters for Fp61 VOLE (arithmetic circuits).
#[derive(Clone, Copy, Debug)]
pub struct LpnParameters {
    /// Total output length.
    pub n: usize,
    /// Seed (base VOLE) size.
    pub k: usize,
    /// Noise weight.
    pub t: usize,
    /// Log2 of bin size.
    pub log_bin_sz: usize,
    /// Pre-extension output length.
    pub n_pre: usize,
    /// Pre-extension noise weight.
    pub t_pre: usize,
    /// Pre-extension seed size.
    pub k_pre: usize,
    /// Pre-extension log bin size.
    pub log_bin_sz_pre: usize,
}

impl LpnParameters {
    /// Production parameters (from EMP's `PrimalLPNParameter`).
    pub fn fp61_default() -> Self {
        Self {
            n: 325_386_240,
            t: 4_965,
            k: 158_000,
            log_bin_sz: 16,
            n_pre: 7_000_000,
            t_pre: 924,
            k_pre: 2_600,
            log_bin_sz_pre: 13,
        }
    }

    /// Small parameters for testing.
    pub fn fp61_test() -> Self {
        Self {
            n: 1000,
            t: 20,
            k: 100,
            log_bin_sz: 4,
            n_pre: 500,
            t_pre: 10,
            k_pre: 50,
            log_bin_sz_pre: 3,
        }
    }

    /// Compute the buffer size for extension.
    pub fn buf_sz(&self) -> usize {
        self.n - self.k
    }
}

/// LPN parameters for GF(2^128) VOLE (boolean circuits).
#[derive(Clone, Copy, Debug)]
pub struct LpnParametersF2k {
    pub n: usize,
    pub t: usize,
    pub k: usize,
    pub log_bin_sz: usize,
    pub n_pre: usize,
    pub t_pre: usize,
    pub k_pre: usize,
    pub log_bin_sz_pre: usize,
}

impl LpnParametersF2k {
    /// Production parameters (from EMP's `PrimalLPNParameterF2128`).
    pub fn f2k_b13() -> Self {
        Self {
            n: 10_485_760,
            t: 1_280,
            k: 425_000,
            log_bin_sz: 13,
            n_pre: 1_000_000,
            t_pre: 600,
            k_pre: 10_000,
            log_bin_sz_pre: 11,
        }
    }

    /// Small parameters for testing.
    pub fn f2k_test() -> Self {
        Self {
            n: 200,
            t: 10,
            k: 50,
            log_bin_sz: 4,
            n_pre: 100,
            t_pre: 5,
            k_pre: 20,
            log_bin_sz_pre: 3,
        }
    }

    pub fn buf_sz(&self) -> usize {
        self.n - self.k
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp61_default_params_valid() {
        let p = LpnParameters::fp61_default();
        assert!(p.n > p.k);
        assert!(p.t < p.k);
        assert!(p.buf_sz() > 0);
    }

    #[test]
    fn f2k_default_params_valid() {
        let p = LpnParametersF2k::f2k_b13();
        assert!(p.n > p.k);
        assert!(p.t < p.k);
    }
}
