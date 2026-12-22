//! Sequential secp256k1 point walk in affine coordinates with one batched inversion.
//! The search walk on targets without AVX-512 IFMA; `ifma_walk` shares its step table.
//!
//! A batch covers `start + i·G` for `i in 0..BATCH`. It is built around the centre
//! `C = start + HALF·G` as `C ± j·G` from a precomputed affine table of `j·G`.
//! `C + jG` and `C − jG` share the denominator `x_j − x_C`, so the batch needs
//! `HALF + 1` inversions (the extra one steps the centre by `BATCH·G`). They are
//! folded into one field inversion with Montgomery's trick.
//!
//! Output points are left unnormalized (x magnitude ≤ 5, y ≤ 3): callers serialize them,
//! which normalizes anyway. The centre stays normalized.
//!
//! Field magnitudes follow k256's lazy-reduction rules: `mul`/`square` take inputs of
//! magnitude ≤ 8 and return magnitude 1, and negation assumes magnitude 1. Debug
//! builds assert these.

use std::sync::LazyLock;

use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::hazmat::FieldArithmetic;
use k256::elliptic_curve::point::{AffineCoordinates, BatchNormalize};
use k256::{AffinePoint, ProjectivePoint, Secp256k1};

pub type FieldElement = <Secp256k1 as FieldArithmetic>::FieldElement;

/// Points per batch.
pub const BATCH: usize = 2048;
pub(crate) const HALF: usize = BATCH / 2;

/// Affine point. Coordinates may be unnormalized (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Affine {
    pub x: FieldElement,
    pub y: FieldElement,
}

impl Affine {
    const ZERO: Self = Self { x: FieldElement::ZERO, y: FieldElement::ZERO };

    /// `p` must not be the identity.
    pub fn from_point(p: &AffinePoint) -> Self {
        Self {
            x: FieldElement::from_repr(p.x()).expect("affine x in field"),
            y: FieldElement::from_repr(p.y()).expect("affine y in field"),
        }
    }
}

/// `start + i·step` for `i in 0..n`; none may be the identity.
pub(crate) fn affine_run(start: ProjectivePoint, step: ProjectivePoint, n: usize) -> Vec<Affine> {
    let step = step.to_affine();
    let points: Vec<_> = std::iter::successors(Some(start), |p| Some(*p + step)).take(n).collect();
    <ProjectivePoint as BatchNormalize<_>>::batch_normalize_vartime(points.as_slice()).iter().map(Affine::from_point).collect()
}

/// `k·G`.
pub(crate) fn times_g(k: usize) -> ProjectivePoint {
    ProjectivePoint::GENERATOR * k256::Scalar::from(k as u64)
}

/// `TABLE[j-1] = j·G` for `j in 1..=HALF`, and `TABLE[HALF] = BATCH·G`.
pub(crate) static TABLE: LazyLock<Vec<Affine>> = LazyLock::new(|| {
    let mut table = affine_run(times_g(1), times_g(1), HALF);
    table.push(Affine::from_point(&times_g(BATCH).to_affine()));
    table
});

/// `a + b` for `a ≠ ±b`, given `inv = 1 / (b.x − a.x)` and `b_y = ±b.y`.
#[inline(always)]
fn add_with_inv(a: &Affine, b_x: &FieldElement, b_y: &FieldElement, inv: &FieldElement) -> Affine {
    // λ = (b_y − a_y) / (b_x − a_x); b_y has magnitude ≤ 2, so b_y − a_y has magnitude ≤ 4.
    let lambda = (*b_y - a.y) * inv;
    // x3 = λ² − a_x − b_x
    let x = (lambda.square() - a.x - b_x).normalize();
    // y3 = λ·(a_x − x3) − a_y
    let y = (lambda * (a.x - x) - a.y).normalize();
    Affine { x, y }
}

/// Like [`add_with_inv`] but leaves `x` (magnitude ≤ 5) and `y` (≤ 3) unnormalized.
#[inline(always)]
fn add_with_inv_lazy(a: &Affine, b_x: &FieldElement, b_y: &FieldElement, inv: &FieldElement) -> Affine {
    let lambda = (*b_y - a.y) * inv;
    // x3 = λ² − a_x − b_x: 1 + 2 + 2 = magnitude 5.
    let x = lambda.square() - a.x - b_x;
    // a_x − x3 has magnitude 1 + 6 = 7 ≤ 8; y3 = 1 + 2 = 3.
    let y = lambda * (a.x + x.negate(5)) - a.y;
    Affine { x, y }
}

/// Walks `start, start + G, start + 2G, …` one batch at a time.
pub struct Walker {
    center: Affine,
    table: &'static [Affine],
    /// Inverses of `x_j − x_C`, reused across batches.
    inv: Box<[FieldElement]>,
}

impl Walker {
    /// The first batch begins at `start` (offset 0).
    pub fn new(start: &ProjectivePoint) -> Self {
        let center = (*start + times_g(HALF)).to_affine();
        Self {
            center: Affine::from_point(&center),
            table: &TABLE,
            inv: vec![FieldElement::ZERO; HALF + 1].into_boxed_slice(),
        }
    }

    /// Writes `start + (k·BATCH + i)·G` into `out[i]` for the k-th call (k from 0),
    /// then advances to the next batch.
    pub fn next_batch(&mut self, out: &mut [Affine; BATCH]) {
        let c = self.center;
        let table = self.table;
        let inv = &mut self.inv;

        // Montgomery batch inversion of d_j = x_j − x_C. inv[j] holds the prefix product first.
        let mut acc = FieldElement::ONE;
        for (slot, q) in inv.iter_mut().zip(table.iter()) {
            *slot = acc;
            acc = acc * (q.x - c.x);
        }
        // Zero only if C = ±jG for some j ≤ BATCH: a random 256-bit key hits this with
        // probability ~2^-245.
        let mut acc_inv = acc
            .invert_vartime()
            .into_option()
            .expect("walk point collided with a small multiple of G");
        for (slot, q) in inv.iter_mut().zip(table.iter()).rev() {
            let d = q.x - c.x;
            *slot = *slot * acc_inv;
            acc_inv = acc_inv * d;
        }

        out[HALF] = c;
        for j in 1..=HALF {
            let q = &table[j - 1];
            let inv_j = &inv[j - 1];
            if j < HALF {
                out[HALF + j] = add_with_inv_lazy(&c, &q.x, &q.y, inv_j);
            }
            out[HALF - j] = add_with_inv_lazy(&c, &q.x, &(-q.y), inv_j);
        }

        let step = &table[HALF];
        self.center = add_with_inv(&c, &step.x, &step.y, &inv[HALF]);
    }

    pub fn new_batch_buffer() -> Box<[Affine; BATCH]> {
        vec![Affine::ZERO; BATCH]
            .into_boxed_slice()
            .try_into()
            .expect("BATCH elements")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::Scalar;

    fn normalized(p: &Affine) -> Affine {
        Affine { x: p.x.normalize(), y: p.y.normalize() }
    }

    #[test]
    fn walk_matches_scalar_multiplication() {
        let k0 = Scalar::from(0x1234_5678_9abc_def0u64) * Scalar::from(0xfedc_ba98_7654_3210u64);
        let start = ProjectivePoint::GENERATOR * k0;
        let mut walker = Walker::new(&start);
        let mut out = Walker::new_batch_buffer();
        for batch in 0..3u64 {
            walker.next_batch(&mut out);
            for i in [0usize, 1, 2, HALF - 1, HALF, HALF + 1, BATCH - 2, BATCH - 1] {
                let k = k0 + Scalar::from(batch * BATCH as u64 + i as u64);
                let want = Affine::from_point(&(ProjectivePoint::GENERATOR * k).to_affine());
                assert_eq!(normalized(&out[i]), want, "batch {batch} index {i}");
            }
        }
        // Every point in the last batch, against a projective walk.
        let mut p = start + ProjectivePoint::GENERATOR * Scalar::from(2 * BATCH as u64);
        for (i, got) in out.iter().enumerate() {
            assert_eq!(normalized(got), Affine::from_point(&p.to_affine()), "index {i}");
            p += AffinePoint::GENERATOR;
        }
    }
}
