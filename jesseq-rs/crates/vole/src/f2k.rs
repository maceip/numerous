//! GF(2^128) VOLE for boolean circuit ZK proofs.
//!
//! Reimplements EMP-toolkit's `SVoleF2k` from `svole.h`.
//! Provides VOLE correlations over the binary extension field
//! for use in boolean ZK proofs (XOR/AND gates).

use jesseq_primitives::AesRng;
use jesseq_primitives::field::F128b;
use crate::base::BaseVoleF2k;
use crate::lpn::LpnF2k;
use crate::params::LpnParametersF2k;
use jesseq_network::party::Party;

/// GF(2^128) VOLE sender (prover side for boolean circuits).
///
/// Holds `(value, mac)` pairs in GF(2^128) where `mac = key + value * delta`.
pub struct VoleSenderF2k {
    values: Vec<F128b>,
    macs: Vec<F128b>,
    cursor: usize,
    params: LpnParametersF2k,
    _rng: AesRng,
}

impl VoleSenderF2k {
    pub fn new(params: LpnParametersF2k) -> Self {
        Self {
            values: Vec::new(),
            macs: Vec::new(),
            cursor: 0,
            params,
            _rng: AesRng::new(),
        }
    }

    /// Initialize: generate base correlations and extend via LPN.
    pub fn setup(&mut self) {
        let mut base = BaseVoleF2k::new(Party::Prover);
        let k = self.params.k;
        let (base_values, base_macs) = base.generate(k, None);

        let buf_sz = self.params.buf_sz();
        let mut lpn = LpnF2k::new(buf_sz, k);
        let (ext_values, ext_macs) = lpn.extend_sender(&base_values, &base_macs);

        self.values = ext_values;
        self.macs = ext_macs;
        self.cursor = 0;
    }

    /// Consume `count` correlations.
    pub fn extend(&mut self, count: usize) -> (Vec<F128b>, Vec<F128b>) {
        if self.cursor + count > self.values.len() {
            self.refill();
        }
        let values = self.values[self.cursor..self.cursor + count].to_vec();
        let macs = self.macs[self.cursor..self.cursor + count].to_vec();
        self.cursor += count;
        (values, macs)
    }

    /// Consume a single correlation.
    pub fn extend_one(&mut self) -> (F128b, F128b) {
        if self.cursor >= self.values.len() {
            self.refill();
        }
        let v = self.values[self.cursor];
        let m = self.macs[self.cursor];
        self.cursor += 1;
        (v, m)
    }

    pub fn remaining(&self) -> usize {
        self.values.len().saturating_sub(self.cursor)
    }

    fn refill(&mut self) {
        let mut base = BaseVoleF2k::new(Party::Prover);
        let k = self.params.k;
        let (bv, bm) = base.generate(k, None);
        let buf_sz = self.params.buf_sz();
        let mut lpn = LpnF2k::new(buf_sz, k);
        let (ev, em) = lpn.extend_sender(&bv, &bm);
        self.values = ev;
        self.macs = em;
        self.cursor = 0;
    }
}

/// GF(2^128) VOLE receiver (verifier side for boolean circuits).
///
/// Holds the global key `delta` in GF(2^128) and key vector satisfying
/// `key = mac + value * delta`.
pub struct VoleReceiverF2k {
    pub delta: F128b,
    keys: Vec<F128b>,
    cursor: usize,
    params: LpnParametersF2k,
    _rng: AesRng,
}

impl VoleReceiverF2k {
    pub fn new(params: LpnParametersF2k) -> Self {
        let mut rng = AesRng::new();
        let delta = F128b::from_u128(rng.next_block().as_u128());
        Self {
            delta,
            keys: Vec::new(),
            cursor: 0,
            params,
            _rng: rng,
        }
    }

    pub fn with_delta(params: LpnParametersF2k, delta: F128b) -> Self {
        Self {
            delta,
            keys: Vec::new(),
            cursor: 0,
            params,
            _rng: AesRng::new(),
        }
    }

    pub fn setup(&mut self) {
        let mut base = BaseVoleF2k::new(Party::Verifier);
        let k = self.params.k;
        let (_, base_keys) = base.generate(k, Some(self.delta));

        let buf_sz = self.params.buf_sz();
        let mut lpn = LpnF2k::new(buf_sz, k);
        let ext_keys = lpn.extend_receiver(&base_keys);

        self.keys = ext_keys;
        self.cursor = 0;
    }

    pub fn extend(&mut self, count: usize) -> Vec<F128b> {
        if self.cursor + count > self.keys.len() {
            self.refill();
        }
        let keys = self.keys[self.cursor..self.cursor + count].to_vec();
        self.cursor += count;
        keys
    }

    pub fn extend_one(&mut self) -> F128b {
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
        let mut base = BaseVoleF2k::new(Party::Verifier);
        let k = self.params.k;
        let (_, bk) = base.generate(k, Some(self.delta));
        let buf_sz = self.params.buf_sz();
        let mut lpn = LpnF2k::new(buf_sz, k);
        let ek = lpn.extend_receiver(&bk);
        self.keys = ek;
        self.cursor = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f2k_sender_extend() {
        let params = LpnParametersF2k::f2k_test();
        let mut sender = VoleSenderF2k::new(params);
        sender.setup();

        let (vals, macs) = sender.extend(10);
        assert_eq!(vals.len(), 10);
        assert_eq!(macs.len(), 10);
    }

    #[test]
    fn f2k_receiver_extend() {
        let params = LpnParametersF2k::f2k_test();
        let mut receiver = VoleReceiverF2k::new(params);
        receiver.setup();

        let keys = receiver.extend(10);
        assert_eq!(keys.len(), 10);
    }
}
