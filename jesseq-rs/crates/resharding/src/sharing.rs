//! Secret sharing primitives for resharding.
//!
//! Implements 0-sharing (zero-constant polynomial sharing) and additive
//! sharing over Fp61 for the node add/remove protocol.

use jesseq_primitives::fp::{add_mod, PR};
use jesseq_primitives::AesRng;
use crate::polynomial::Polynomial;

/// Zero-sharing generator.
///
/// Generates shares from a random polynomial with zero constant term,
/// meaning the shares sum to zero (enabling secret redistribution).
pub struct ZeroSharing {
    /// The random polynomial with f(0) = 0.
    poly: Polynomial,
}

impl ZeroSharing {
    /// Create a new zero-sharing with the given threshold (polynomial degree).
    pub fn new(threshold: usize) -> Self {
        Self {
            poly: Polynomial::random_zero_polynomial(threshold),
        }
    }

    /// Generate shares for `n` nodes at evaluation points 1..=n.
    pub fn generate(&self, n: usize) -> Vec<u64> {
        (1..=n).map(|i| self.poly.evaluate(i as u64)).collect()
    }

    /// Verify that shares are consistent with a 0-sharing.
    ///
    /// Given enough shares, interpolation should recover f(0) = 0.
    pub fn verify(shares: &[(u64, u64)]) -> bool {
        if shares.is_empty() {
            return true;
        }
        let poly = Polynomial::interpolate(shares);
        poly.evaluate(0) == 0
    }
}

/// Generate additive shares of a value.
///
/// Splits `secret` into `n` random shares that sum to `secret` mod PR.
pub fn additive_share(secret: u64, n: usize) -> Vec<u64> {
    let mut rng = AesRng::new();
    let mut shares = Vec::with_capacity(n);
    let mut sum = 0u64;

    for _ in 0..n - 1 {
        let s = rng.random_u64() % PR;
        shares.push(s);
        sum = add_mod(sum, s);
    }

    // Last share = secret - sum(others)
    let last = if secret >= sum {
        secret - sum
    } else {
        PR - sum + secret
    };
    shares.push(last);

    shares
}

/// Reconstruct a secret from additive shares.
pub fn additive_reconstruct(shares: &[u64]) -> u64 {
    let mut sum = 0u64;
    for &s in shares {
        sum = add_mod(sum, s);
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_sharing_sums_to_zero() {
        let zs = ZeroSharing::new(2);
        let shares = zs.generate(5);
        // Verify at the polynomial level
        let points: Vec<(u64, u64)> = shares.iter()
            .enumerate()
            .map(|(i, &s)| ((i + 1) as u64, s))
            .collect();
        assert!(ZeroSharing::verify(&points[..3])); // Need threshold+1 points
    }

    #[test]
    fn additive_sharing_reconstructs() {
        let secret = 42u64;
        let shares = additive_share(secret, 5);
        let reconstructed = additive_reconstruct(&shares);
        assert_eq!(reconstructed, secret);
    }

    #[test]
    fn additive_sharing_large_value() {
        let secret = PR - 1;
        let shares = additive_share(secret, 3);
        let reconstructed = additive_reconstruct(&shares);
        assert_eq!(reconstructed, secret);
    }
}
