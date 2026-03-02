//! Polynomial arithmetic over Fp61 for secret sharing.
//!
//! Implements polynomial evaluation, interpolation, and random polynomial
//! generation for the resharding protocol's 0-sharing scheme.

use jesseq_primitives::fp::{add_mod, mult_mod, sub_mod, neg_mod, PR};
use jesseq_primitives::AesRng;

/// Polynomial over Fp61, stored as a vector of coefficients.
///
/// `coeffs[i]` is the coefficient of x^i.
#[derive(Clone, Debug)]
pub struct Polynomial {
    pub coeffs: Vec<u64>,
}

impl Polynomial {
    /// Create a polynomial from coefficients.
    pub fn new(coeffs: Vec<u64>) -> Self {
        Self { coeffs }
    }

    /// Degree of the polynomial.
    pub fn degree(&self) -> usize {
        if self.coeffs.is_empty() { 0 } else { self.coeffs.len() - 1 }
    }

    /// Evaluate using Horner's method.
    pub fn evaluate(&self, x: u64) -> u64 {
        if self.coeffs.is_empty() {
            return 0;
        }
        let mut result = 0u64;
        for i in (0..self.coeffs.len()).rev() {
            result = add_mod(mult_mod(result, x), self.coeffs[i]);
        }
        result
    }

    /// Generate a random polynomial with the given constant term and degree.
    pub fn random_with_constant(constant: u64, degree: usize) -> Self {
        let mut rng = AesRng::new();
        let mut coeffs = Vec::with_capacity(degree + 1);
        coeffs.push(constant);
        for _ in 0..degree {
            coeffs.push(rng.random_u64() % PR);
        }
        Self { coeffs }
    }

    /// Generate a random polynomial with zero constant term (for 0-sharing).
    pub fn random_zero_polynomial(degree: usize) -> Self {
        Self::random_with_constant(0, degree)
    }

    /// Lagrange interpolation from a set of (x, y) points.
    ///
    /// Given `n` points, recovers the unique polynomial of degree < n
    /// passing through all points.
    pub fn interpolate(points: &[(u64, u64)]) -> Self {
        let n = points.len();
        let mut coeffs = vec![0u64; n];

        for i in 0..n {
            let (xi, yi) = points[i];

            // Compute Lagrange basis polynomial coefficient
            let mut basis_coeffs = vec![0u64; n];
            basis_coeffs[0] = 1;

            let mut denominator = 1u64;
            let mut terms_count = 0;

            for j in 0..n {
                if i == j {
                    continue;
                }
                let (xj, _) = points[j];
                denominator = mult_mod(denominator, sub_mod(xi, xj));

                // Multiply current basis by (x - xj)
                let mut new_coeffs = vec![0u64; n];
                for k in (0..=terms_count).rev() {
                    // x * basis_coeffs[k] goes to new_coeffs[k+1]
                    new_coeffs[k + 1] = add_mod(new_coeffs[k + 1], basis_coeffs[k]);
                    // -xj * basis_coeffs[k] goes to new_coeffs[k]
                    new_coeffs[k] = add_mod(new_coeffs[k], mult_mod(neg_mod(xj), basis_coeffs[k]));
                }
                basis_coeffs = new_coeffs;
                terms_count += 1;
            }

            // Scale by yi / denominator
            let inv_denom = mod_inverse(denominator);
            let scale = mult_mod(yi, inv_denom);

            for k in 0..n {
                coeffs[k] = add_mod(coeffs[k], mult_mod(basis_coeffs[k], scale));
            }
        }

        Self { coeffs }
    }
}

/// Modular inverse via Fermat's little theorem: a^(p-2) mod p.
pub fn mod_inverse(a: u64) -> u64 {
    mod_pow(a, PR - 2)
}

/// Modular exponentiation by squaring.
pub fn mod_pow(mut base: u64, mut exp: u64) -> u64 {
    let mut result = 1u64;
    base = base % PR;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mult_mod(result, base);
        }
        exp >>= 1;
        base = mult_mod(base, base);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polynomial_evaluate() {
        // f(x) = 3 + 2x + x^2
        let p = Polynomial::new(vec![3, 2, 1]);
        assert_eq!(p.evaluate(0), 3);
        assert_eq!(p.evaluate(1), 6); // 3 + 2 + 1
        assert_eq!(p.evaluate(2), 11); // 3 + 4 + 4
    }

    #[test]
    fn zero_polynomial_at_zero() {
        let p = Polynomial::random_zero_polynomial(3);
        assert_eq!(p.evaluate(0), 0);
    }

    #[test]
    fn interpolation_recovers() {
        // Points from f(x) = 3 + 2x: (1,5), (2,7), (3,9)
        let points = vec![(1, 5), (2, 7), (3, 9)];
        let p = Polynomial::interpolate(&points);
        assert_eq!(p.evaluate(1), 5);
        assert_eq!(p.evaluate(2), 7);
        assert_eq!(p.evaluate(3), 9);
        assert_eq!(p.evaluate(0), 3); // Recovers constant term
    }

    #[test]
    fn mod_inverse_correct() {
        let a = 42u64;
        let inv = mod_inverse(a);
        assert_eq!(mult_mod(a, inv), 1);
    }
}
