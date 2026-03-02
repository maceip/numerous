//! VOLE Receiver (verifier-side) for Fp61.
//!
//! Manages a buffer of VOLE keys for the verifier.
//! The receiver holds the global MAC key `delta` and keys satisfying
//! `key = mac + value * delta`.

use jesseq_primitives::AesRng;
use jesseq_primitives::fp::PR;
use jesseq_network::party::Party;
use crate::base::BaseVoleFp;
use crate::lpn::LpnFp;
use crate::params::LpnParameters;

/// VOLE receiver for Fp61 arithmetic circuits.
pub struct VoleReceiver {
    /// Global MAC key.
    pub delta: u64,
    keys: Vec<u64>,
    cursor: usize,
    params: LpnParameters,
    _rng: AesRng,
}

impl VoleReceiver {
    pub fn new(params: LpnParameters) -> Self {
        let mut rng = AesRng::new();
        let delta = rng.random_u64() % PR;
        Self {
            delta,
            keys: Vec::new(),
            cursor: 0,
            params,
            _rng: rng,
        }
    }

    pub fn with_delta(params: LpnParameters, delta: u64) -> Self {
        Self {
            delta,
            keys: Vec::new(),
            cursor: 0,
            params,
            _rng: AesRng::new(),
        }
    }

    pub fn setup(&mut self) {
        let mut base = BaseVoleFp::new(Party::Verifier);
        let k = self.params.k;
        let (_, base_keys) = base.generate(k, Some(self.delta));

        let buf_sz = self.params.buf_sz();
        let mut lpn = LpnFp::new(buf_sz, k);
        let ext_keys = lpn.extend_receiver(&base_keys);

        self.keys = ext_keys;
        self.cursor = 0;
    }

    /// Consume `count` keys.
    pub fn extend(&mut self, count: usize) -> Vec<u64> {
        if self.cursor + count > self.keys.len() {
            self.refill();
        }
        let keys = self.keys[self.cursor..self.cursor + count].to_vec();
        self.cursor += count;
        keys
    }

    /// Consume a single key.
    pub fn extend_one(&mut self) -> u64 {
        if self.cursor >= self.keys.len() {
            self.refill();
        }
        let k = self.keys[self.cursor];
        self.cursor += 1;
        k
    }

    pub fn remaining(&self) -> usize {
        self.keys.len().saturating_sub(self.cursor)
    }

    fn refill(&mut self) {
        let mut base = BaseVoleFp::new(Party::Verifier);
        let k = self.params.k;
        let (_, bk) = base.generate(k, Some(self.delta));
        let buf_sz = self.params.buf_sz();
        let mut lpn = LpnFp::new(buf_sz, k);
        let ek = lpn.extend_receiver(&bk);
        self.keys = ek;
        self.cursor = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_params() -> LpnParameters {
        LpnParameters {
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

    #[test]
    fn receiver_extend() {
        let mut receiver = VoleReceiver::new(test_params());
        receiver.setup();

        let keys = receiver.extend(10);
        assert_eq!(keys.len(), 10);
    }

    #[test]
    fn receiver_delta_in_range() {
        let receiver = VoleReceiver::new(test_params());
        assert!(receiver.delta < PR);
    }
}
