//! GLV address candidates: the [`GlvWalk`] interface both walks share, key recovery, and
//! the scalar walk (`ec_walk` points written straight into 8-way Keccak lanes; `ifma_walk`
//! derives them in its own lanes).
//!
//! Each walked point P yields 6 pubkeys: ±P, ±φ(P), ±φ²(P), where φ(x, y) = (β·x, y).
//! Only β·x takes a field multiplication: −y = p − y, and β²·x = −x − β·x because
//! 1 + β + β² = 0. Those two run on 256-bit integers, which is cheaper than more
//! field ops and serializations.

use std::sync::LazyLock;

use k256::{FieldBytes, ProjectivePoint, Scalar};
use k256::elliptic_curve::ff::PrimeField;

use crate::ec_walk::{Affine, BATCH, FieldElement, Walker};
use crate::keccak_x8::keccak256_x8;

/// Candidates per walked point.
pub const PER_POINT: usize = 6;
/// Points per [`fill_lanes`] call: 4 × 6 = 24 candidates = 3 Keccak batches of 8.
const POINTS_PER_FILL: usize = 4;
const BATCHES_PER_FILL: usize = POINTS_PER_FILL * PER_POINT / 8;

/// Keccak input for 8 messages: `[lane][message]`, lane j = little-endian u64 at bytes 8j.
type Lanes = [[u64; 8]; 8];

/// Big-endian β bytes (cube root of unity in F_p).
const BETA_BYTES: [u8; 32] = [
    0x7a, 0xe9, 0x6a, 0x2b, 0x65, 0x7c, 0x07, 0x10, 0x6e, 0x64, 0x47, 0x9e, 0xac, 0x34, 0x34, 0xe9,
    0x9c, 0xf0, 0x49, 0x75, 0x12, 0xf5, 0x89, 0x95, 0xc1, 0x39, 0x6c, 0x28, 0x71, 0x95, 0x01, 0xee,
];

pub static BETA: LazyLock<FieldElement> = LazyLock::new(|| {
    FieldElement::from_repr(BETA_BYTES.into()).expect("GLV beta is a valid field element")
});

/// Big-endian λ bytes (cube root of unity in the scalar field): φ(P) = λ·P.
const LAMBDA_BYTES: [u8; 32] = [
    0x53, 0x63, 0xad, 0x4c, 0xc0, 0x5c, 0x30, 0xe0, 0xa5, 0x26, 0x1c, 0x02, 0x88, 0x12, 0x64, 0x5a,
    0x12, 0x2e, 0x22, 0xea, 0x20, 0x81, 0x66, 0x78, 0xdf, 0x02, 0x96, 0x7c, 0x1b, 0x23, 0xbd, 0x72,
];

static LAMBDA: LazyLock<Scalar> =
    LazyLock::new(|| Scalar::from_repr(LAMBDA_BYTES.into()).expect("GLV lambda is a valid scalar"));

/// Private key of candidate `which` of the point `(base + offset)·G`: `±λ^power·(base + offset)`.
/// `which`: bit 0 = negate, bits 1.. = endomorphism power (0/1/2).
pub fn recover_scalar(base: &Scalar, offset: u64, which: u8) -> Scalar {
    let mut k = *base + Scalar::from(offset);
    for _ in 0..which >> 1 {
        k *= *LAMBDA;
    }
    if which & 1 != 0 { -k } else { k }
}

/// `LANES` walks `start, start + G, …`, hashing the 6 candidates of every point.
pub trait GlvWalk {
    const LANES: usize;
    /// Addresses hashed per batch.
    const ADDRS: u64 = (BATCH * Self::LANES * PER_POINT) as u64;

    /// Lane `l` begins at `starts[l]` (offset 0); `starts` has `LANES` points.
    fn new(starts: &[ProjectivePoint]) -> Self;

    /// Hashes the next batch: calls `f(lane, i, which, digest)` for every candidate of
    /// `start + (k·BATCH + i)·G` on the k-th call, `which` as in [`recover_scalar`].
    /// Returns true, ending the batch early, once `f` does.
    fn next_hashes(&mut self, f: impl FnMut(usize, usize, u8, &[u8; 32]) -> bool) -> bool;
}

/// One walk on `ec_walk`, 4 points per 3 Keccak calls.
pub struct ScalarWalk {
    walker: Walker,
    points: Box<[Affine; BATCH]>,
    beta: FieldElement,
    /// 8-way Keccak backend (the bench compares them).
    pub hash: fn(&Lanes, &mut [[u8; 32]; 8]),
}

impl GlvWalk for ScalarWalk {
    const LANES: usize = 1;

    fn new(starts: &[ProjectivePoint]) -> Self {
        Self { walker: Walker::new(&starts[0]), points: Walker::new_batch_buffer(), beta: *BETA, hash: keccak256_x8 }
    }

    #[inline(always)]
    fn next_hashes(&mut self, mut f: impl FnMut(usize, usize, u8, &[u8; 32]) -> bool) -> bool {
        const { assert!(BATCH % POINTS_PER_FILL == 0) };
        let mut lanes = [[[0; 8]; 8]; BATCHES_PER_FILL];
        let mut hashes = [[0; 32]; 8];
        self.walker.next_batch(&mut self.points);
        for (group, points) in self.points.chunks_exact(POINTS_PER_FILL).enumerate() {
            fill_lanes(points, &self.beta, &mut lanes);
            for (batch, batch_lanes) in lanes.iter().enumerate() {
                (self.hash)(batch_lanes, &mut hashes);
                for (m, hash) in hashes.iter().enumerate() {
                    let c = batch * 8 + m;
                    if f(0, group * POINTS_PER_FILL + c / PER_POINT, (c % PER_POINT) as u8, hash) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// secp256k1 p as little-endian u64 limbs.
pub(crate) const P: [u64; 4] = [0xFFFF_FFFE_FFFF_FC2F, u64::MAX, u64::MAX, u64::MAX];
/// 2^256 − p.
pub(crate) const P_COMPLEMENT: u64 = 0x1_0000_03D1;

/// Little-endian limbs of a field element (any magnitude; serialization normalizes).
#[inline(always)]
pub(crate) fn limbs(fe: &FieldElement) -> [u64; 4] {
    let b: FieldBytes = fe.to_bytes();
    core::array::from_fn(|k| u64::from_be_bytes(b[24 - 8 * k..32 - 8 * k].try_into().unwrap()))
}

/// Inverse of [`limbs`]; `w` must be < p.
#[cfg(any(ifma, test))]
pub(crate) fn from_limbs(w: &[u64; 4]) -> FieldElement {
    let mut b = [0u8; 32];
    for k in 0..4 {
        b[24 - 8 * k..32 - 8 * k].copy_from_slice(&w[k].to_be_bytes());
    }
    FieldElement::from_repr(b.into()).expect("< p")
}

/// −a mod p for a < p.
#[inline(always)]
fn neg(a: [u64; 4]) -> [u64; 4] {
    if a == [0; 4] {
        return a;
    }
    let mut r = [0u64; 4];
    let mut borrow = false;
    for k in 0..4 {
        (r[k], borrow) = P[k].borrowing_sub(a[k], borrow);
    }
    r
}

/// a + b mod p for a, b < p.
#[inline(always)]
fn add_mod(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut s = [0u64; 4];
    let mut carry = false;
    for k in 0..4 {
        (s[k], carry) = a[k].carrying_add(b[k], carry);
    }
    // s ≥ p (or overflowed) iff s + (2^256 − p) carries out; that sum is then s − p.
    let mut t = [0u64; 4];
    let mut c2 = false;
    for k in 0..4 {
        (t[k], c2) = s[k].carrying_add(if k == 0 { P_COMPLEMENT } else { 0 }, c2);
    }
    if carry | c2 { t } else { s }
}

/// Writes the 64-byte pubkey x‖y (big-endian coordinates) into message `m` of `lanes`.
#[inline(always)]
fn put(lanes: &mut Lanes, m: usize, x: &[u64; 4], y: &[u64; 4]) {
    for k in 0..4 {
        lanes[k][m] = x[3 - k].swap_bytes();
        lanes[4 + k][m] = y[3 - k].swap_bytes();
    }
}

/// Fills the Keccak input for `POINTS_PER_FILL` points. Candidate `c` (0..24) lands in
/// batch `c / 8`, message `c % 8`, and is point `c / 6` with `which = c % 6`:
/// bit 0 = negate y, bits 1.. = endomorphism power (0/1/2).
#[inline(always)]
fn fill_lanes(points: &[Affine], beta: &FieldElement, out: &mut [Lanes; BATCHES_PER_FILL]) {
    debug_assert_eq!(points.len(), POINTS_PER_FILL);
    for (pi, p) in points.iter().enumerate() {
        let x = limbs(&p.x);
        let y = limbs(&p.y);
        let x_phi = limbs(&(p.x * beta));
        let y_neg = neg(y);
        let x_phi2 = neg(add_mod(x, x_phi));
        let cands = [(&x, &y), (&x, &y_neg), (&x_phi, &y), (&x_phi, &y_neg), (&x_phi2, &y), (&x_phi2, &y_neg)];
        for (which, (cx, cy)) in cands.into_iter().enumerate() {
            let c = pi * PER_POINT + which;
            put(&mut out[c / 8], c % 8, cx, cy);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Integer −a and a + b agree with field arithmetic, edge values included.
    #[test]
    fn integer_ops_match_field() {
        let p1 = [P[0] - 1, P[1], P[2], P[3]];
        let vals = [[0, 0, 0, 0], [1, 0, 0, 0], p1, [P_COMPLEMENT, 0, 0, 0], limbs(&BETA), [u64::MAX, 7, 0, 1 << 63]];
        for a in vals {
            assert_eq!(from_limbs(&neg(a)), (-from_limbs(&a)).normalize(), "neg {a:x?}");
            for b in vals {
                assert_eq!(from_limbs(&add_mod(a, b)), (from_limbs(&a) + from_limbs(&b)).normalize(), "add {a:x?} {b:x?}");
            }
        }
        // β² x = −x − β x
        let x = limbs(&BETA.square());
        let bx = limbs(&(BETA.square() * *BETA));
        assert_eq!(from_limbs(&neg(add_mod(x, bx))), (BETA.square() * BETA.square()).normalize());
    }
}
