//! VOLE Sender (prover-side) for Fp61.
//!
//! Manages a buffer of VOLE correlations `(value, mac)` for the prover.
//! Correlations satisfy `key = mac + value * delta`.

use jesseq_primitives::AesRng;
use jesseq_network::party::Party;
use crate::base::BaseVoleFp;
use crate::lpn::LpnFp;
use crate::params::LpnParameters;

/// VOLE sender for Fp61 arithmetic circuits.
///
/// Corresponds to the sender half of EMP's stacking-VOLE.
pub struct VoleSender {
    values: Vec<u64>,
    macs: Vec<u64>,
    cursor: usize,
    params: LpnParameters,
    _rng: AesRng,
}

impl VoleSender {
    pub fn new(params: LpnParameters) -> Self {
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
        let mut base = BaseVoleFp::new(Party::Prover);
        let k = self.params.k;
        let (base_vals, base_macs) = base.generate(k, None);

        let buf_sz = self.params.buf_sz();
        let mut lpn = LpnFp::new(buf_sz, k);
        let (ext_vals, ext_macs) = lpn.extend_sender(&base_vals, &base_macs);

        self.values = ext_vals;
        self.macs = ext_macs;
        self.cursor = 0;
    }

    /// Consume `count` correlations.
    pub fn extend(&mut self, count: usize) -> (Vec<u64>, Vec<u64>) {
        if self.cursor + count > self.values.len() {
            self.refill();
        }
        let values = self.values[self.cursor..self.cursor + count].to_vec();
        let macs = self.macs[self.cursor..self.cursor + count].to_vec();
        self.cursor += count;
        (values, macs)
    }

    /// Consume a single correlation.
    pub fn extend_one(&mut self) -> (u64, u64) {
        if self.cursor >= self.values.len() {
            self.refill();
        }
        let v = self.values[self.cursor];
        let m = self.macs[self.cursor];
        self.cursor += 1;
        (v, m)
    }

    /// How many correlations remain in the buffer.
    pub fn remaining(&self) -> usize {
        self.values.len().saturating_sub(self.cursor)
    }

    fn refill(&mut self) {
        let mut base = BaseVoleFp::new(Party::Prover);
        let k = self.params.k;
        let (bv, bm) = base.generate(k, None);
        let buf_sz = self.params.buf_sz();
        let mut lpn = LpnFp::new(buf_sz, k);
        let (ev, em) = lpn.extend_sender(&bv, &bm);
        self.values = ev;
        self.macs = em;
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
    fn sender_extend() {
        let mut sender = VoleSender::new(test_params());
        sender.setup();

        let (vals, macs) = sender.extend(10);
        assert_eq!(vals.len(), 10);
        assert_eq!(macs.len(), 10);
    }

    #[test]
    fn sender_extend_one() {
        let mut sender = VoleSender::new(test_params());
        sender.setup();

        let (v1, m1) = sender.extend_one();
        let (v2, m2) = sender.extend_one();
        // Values should differ (with overwhelming probability)
        assert!(v1 != v2 || m1 != m2);
    }
}
