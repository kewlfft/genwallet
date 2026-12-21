//! 8 independent secp256k1 walks, one per AVX-512 lane, with field arithmetic in 5×52-bit
//! limbs on IFMA (vpmadd52{lo,hi}uq). Same algorithm as [`crate::ec_walk`]: each batch is
//! `C ± j·G` around a centre with one Montgomery-batched inversion (per lane, via k256).
//!
//! Lane `l` of every vector belongs to walk `l`, which is also message `l` of the 8-way
//! Keccak, so a walked point's 6 GLV candidates hash in 6 calls with no transposition.
//!
//! Limb invariant "W" (every op's output): limbs 0..3 < 2^52, limb 4 ≤ 2^48, so the value
//! is < 2^256 + 2^208 < 2p (weakly reduced). `mul` needs inputs in W.
//!
//! Compiled only when the target has AVX-512 IFMA and BW (`target-cpu=native` on such a CPU).
#![allow(unused_unsafe, clippy::needless_range_loop)]

use core::arch::x86_64::*;

use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::point::{AffineCoordinates, BatchNormalize};
use k256::{AffinePoint, ProjectivePoint, Scalar};

use crate::ec_walk::FieldElement;
use crate::keccak_x8::keccak256_x8;

/// Points per batch and walk.
pub const BATCH: usize = 2048;
const HALF: usize = BATCH / 2;
/// Walks per thread (AVX-512 lanes).
pub const LANES: usize = 8;

pub type V = __m512i;

#[derive(Clone, Copy)]
pub struct Fe(pub [V; 5]);

const M52: u64 = (1 << 52) - 1;
const M48: u64 = (1 << 48) - 1;
/// 2^256 ≡ C (mod p).
const C: u64 = 0x1_0000_03D1;
/// 2^260 ≡ R (mod p).
const R: u64 = C << 4;
/// 2p in limbs, each ≥ the matching W limb, so a + 2p − b never goes negative.
const TWO_P: [u64; 5] = [2 * ((1 << 52) - C), 2 * M52, 2 * M52, 2 * M52, 2 * M48];

#[inline(always)]
fn s(x: u64) -> V { unsafe { _mm512_set1_epi64(x as i64) } }
#[inline(always)]
fn zero() -> V { unsafe { _mm512_setzero_si512() } }
#[inline(always)]
fn add(a: V, b: V) -> V { unsafe { _mm512_add_epi64(a, b) } }
#[inline(always)]
fn and(a: V, m: u64) -> V { unsafe { _mm512_and_si512(a, s(m)) } }
#[inline(always)]
fn lo(acc: V, a: V, b: V) -> V { unsafe { _mm512_madd52lo_epu64(acc, a, b) } }
#[inline(always)]
fn hi(acc: V, a: V, b: V) -> V { unsafe { _mm512_madd52hi_epu64(acc, a, b) } }

/// Carries limbs 0..3 into 52 bits; limb 4 keeps the rest. Limbs must be < 2^63.
#[inline(always)]
fn carry(c: &mut [V; 5]) {
    for k in 0..4 {
        c[k + 1] = add(c[k + 1], unsafe { _mm512_srli_epi64::<52>(c[k]) });
        c[k] = and(c[k], M52);
    }
}

/// Brings limbs (< 2^62, plus `extra_top` < 2^51 counting units of 2^256) into W.
#[inline(always)]
fn reduce(mut c: [V; 5], extra_top: V) -> Fe {
    carry(&mut c);
    let top = add(unsafe { _mm512_srli_epi64::<48>(c[4]) }, extra_top);
    c[4] = and(c[4], M48);
    c[0] = lo(c[0], top, s(C));
    c[1] = hi(c[1], top, s(C));
    carry(&mut c);
    Fe(c)
}

impl Fe {
    pub fn one() -> Self { Fe([s(1), zero(), zero(), zero(), zero()]) }
    pub fn splat(l: &[u64; 5]) -> Self { Fe(l.map(s)) }
}

#[inline(always)]
pub fn mul(a: &Fe, b: &Fe) -> Fe {
    let (a, b) = (&a.0, &b.0);
    let mut c = [zero(); 10];
    for i in 0..5 {
        for j in 0..5 {
            c[i + j] = lo(c[i + j], a[i], b[j]);
            c[i + j + 1] = hi(c[i + j + 1], a[i], b[j]);
        }
    }
    // Columns 5..9 to 52 bits (c9 < 2^45 + 2^5 since a4, b4 ≤ 2^48), then fold ×R.
    for k in 5..9 {
        c[k + 1] = add(c[k + 1], unsafe { _mm512_srli_epi64::<52>(c[k]) });
        c[k] = and(c[k], M52);
    }
    let r = s(R);
    let mut c5 = zero();
    for k in 5..10 {
        c[k - 5] = lo(c[k - 5], c[k], r);
        if k < 9 { c[k - 4] = hi(c[k - 4], c[k], r); } else { c5 = hi(c5, c[k], r); }
    }
    // c5 counts units of 2^260 = 16 · 2^256.
    reduce([c[0], c[1], c[2], c[3], c[4]], unsafe { _mm512_slli_epi64::<4>(c5) })
}

#[inline(always)]
pub fn sq(a: &Fe) -> Fe { mul(a, a) }

#[inline(always)]
pub fn sub(a: &Fe, b: &Fe) -> Fe {
    reduce(core::array::from_fn(|k| unsafe { _mm512_sub_epi64(add(a.0[k], s(TWO_P[k])), b.0[k]) }), zero())
}

#[inline(always)]
pub fn neg(b: &Fe) -> Fe {
    reduce(core::array::from_fn(|k| unsafe { _mm512_sub_epi64(s(TWO_P[k]), b.0[k]) }), zero())
}

#[inline(always)]
pub fn addf(a: &Fe, b: &Fe) -> Fe {
    reduce(core::array::from_fn(|k| add(a.0[k], b.0[k])), zero())
}

/// Fully reduced (< p).
#[inline(always)]
pub fn canon(a: &Fe) -> Fe {
    let mut t = a.0;
    t[0] = add(t[0], s(C));
    carry(&mut t);
    unsafe {
        let ge_p = _mm512_test_epi64_mask(t[4], s(!M48));
        t[4] = and(t[4], M48);
        Fe(core::array::from_fn(|i| _mm512_mask_blend_epi64(ge_p, a.0[i], t[i])))
    }
}

/// 64-bit words, least significant first, of a canonical value.
#[inline(always)]
fn words(a: &Fe) -> [V; 4] {
    let l = &a.0;
    unsafe {
        [
            _mm512_or_si512(l[0], _mm512_slli_epi64::<52>(l[1])),
            _mm512_or_si512(_mm512_srli_epi64::<12>(l[1]), _mm512_slli_epi64::<40>(l[2])),
            _mm512_or_si512(_mm512_srli_epi64::<24>(l[2]), _mm512_slli_epi64::<28>(l[3])),
            _mm512_or_si512(_mm512_srli_epi64::<36>(l[3]), _mm512_slli_epi64::<16>(l[4])),
        ]
    }
}

const BSWAP64: [u8; 64] = {
    let mut t = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        t[i] = (i & !7) as u8 + 7 - (i & 7) as u8;
        i += 1;
    }
    t
};

/// Keccak lanes 0..4 of the big-endian encoding of a canonical value.
#[inline(always)]
pub fn keccak_lanes(a: &Fe) -> [V; 4] {
    let w = words(a);
    unsafe {
        let idx = _mm512_loadu_si512(BSWAP64.as_ptr() as *const _);
        let idx = _mm512_and_si512(idx, s(0x0f0f_0f0f_0f0f_0f0f)); // within 128-bit lanes
        [w[3], w[2], w[1], w[0]].map(|v| _mm512_shuffle_epi8(v, idx))
    }
}

/// Per-lane little-endian words of a canonical value: `out[lane][k]`.
pub fn to_lane_words(a: &Fe) -> [[u64; 4]; 8] {
    let w = words(&canon(a));
    let mut t = [[0u64; 8]; 4];
    for k in 0..4 { unsafe { _mm512_storeu_si512(t[k].as_mut_ptr() as *mut _, w[k]) } }
    core::array::from_fn(|lane| core::array::from_fn(|k| t[k][lane]))
}

pub fn from_lane_words(w: &[[u64; 4]; 8]) -> Fe {
    let limbs: [[u64; 5]; 8] = core::array::from_fn(|lane| limbs52(&w[lane]));
    Fe(core::array::from_fn(|k| unsafe {
        let col: [u64; 8] = core::array::from_fn(|lane| limbs[lane][k]);
        _mm512_loadu_si512(col.as_ptr() as *const _)
    }))
}

pub fn limbs52(w: &[u64; 4]) -> [u64; 5] {
    [
        w[0] & M52,
        (w[0] >> 52 | w[1] << 12) & M52,
        (w[1] >> 40 | w[2] << 24) & M52,
        (w[2] >> 28 | w[3] << 36) & M52,
        w[3] >> 16,
    ]
}

pub fn words_of(fe: &FieldElement) -> [u64; 4] {
    let b = fe.to_bytes();
    core::array::from_fn(|k| u64::from_be_bytes(b[24 - 8 * k..32 - 8 * k].try_into().unwrap()))
}

fn fe_of(w: &[u64; 4]) -> FieldElement {
    let mut b = [0u8; 32];
    for k in 0..4 { b[24 - 8 * k..32 - 8 * k].copy_from_slice(&w[k].to_be_bytes()); }
    FieldElement::from_repr(b.into()).expect("< p")
}

/// Per-lane inversion through k256 (8 per batch, negligible).
fn invert8(a: &Fe) -> Fe {
    let w = to_lane_words(a);
    let inv: [[u64; 4]; 8] = core::array::from_fn(|lane| {
        let x = fe_of(&w[lane]).invert_vartime().into_option().expect("walk collided with a small multiple of G");
        words_of(&x)
    });
    from_lane_words(&inv)
}

pub struct Walker8 {
    cx: Fe,
    cy: Fe,
    tx: Vec<[u64; 5]>,
    ty: Vec<[u64; 5]>,
    tny: Vec<[u64; 5]>,
    inv: Vec<Fe>,
}

impl Walker8 {
    /// Lane `l` begins at `starts[l]` (offset 0).
    pub fn new(starts: &[ProjectivePoint; LANES]) -> Self {
        let (half, batch) = (HALF, BATCH);
        let mut pts = Vec::with_capacity(half + 1);
        let mut p = ProjectivePoint::GENERATOR;
        for _ in 0..half {
            pts.push(p);
            p += AffinePoint::GENERATOR;
        }
        pts.push(ProjectivePoint::GENERATOR * Scalar::from(batch as u64));
        let aff = <ProjectivePoint as BatchNormalize<_>>::batch_normalize_vartime(pts.as_slice());
        let xy = |a: &AffinePoint| {
            let x = FieldElement::from_repr(a.x()).unwrap();
            let y = FieldElement::from_repr(a.y()).unwrap();
            (limbs52(&words_of(&x)), limbs52(&words_of(&y)), limbs52(&words_of(&(-y).normalize())))
        };
        let (mut tx, mut ty, mut tny) = (vec![], vec![], vec![]);
        for a in aff.iter() {
            let (x, y, ny) = xy(a);
            tx.push(x);
            ty.push(y);
            tny.push(ny);
        }
        let half_g = ProjectivePoint::GENERATOR * Scalar::from(half as u64);
        let centers: [AffinePoint; LANES] = core::array::from_fn(|l| (starts[l] + half_g).to_affine());
        let cw = |f: fn(&AffinePoint) -> FieldElement| -> Fe {
            from_lane_words(&core::array::from_fn(|l| words_of(&f(&centers[l]))))
        };
        Self {
            cx: cw(|a| FieldElement::from_repr(a.x()).unwrap()),
            cy: cw(|a| FieldElement::from_repr(a.y()).unwrap()),
            tx,
            ty,
            tny,
            inv: vec![Fe::one(); half + 1],
        }
    }

    /// Calls `emit(i, x, y)` for `start + (k·BATCH + i)·G` in every lane on the k-th call
    /// (k from 0), in no particular order of `i`. `x` and `y` are in W.
    #[inline(always)]
    pub fn next_batch(&mut self, mut emit: impl FnMut(usize, &Fe, &Fe)) {
        let half = HALF;
        let (cx, cy) = (self.cx, self.cy);
        let mut acc = Fe::one();
        for j in 0..=half {
            self.inv[j] = acc;
            acc = mul(&acc, &sub(&Fe::splat(&self.tx[j]), &cx));
        }
        let mut ai = invert8(&acc);
        for j in (0..=half).rev() {
            let d = sub(&Fe::splat(&self.tx[j]), &cx);
            self.inv[j] = mul(&self.inv[j], &ai);
            ai = mul(&ai, &d);
        }
        emit(half, &cx, &cy);
        for j in 1..=half {
            let qx = Fe::splat(&self.tx[j - 1]);
            let inv = self.inv[j - 1];
            if j < half {
                let (x, y) = add_pt(&cx, &cy, &qx, &Fe::splat(&self.ty[j - 1]), &inv);
                emit(half + j, &x, &y);
            }
            let (x, y) = add_pt(&cx, &cy, &qx, &Fe::splat(&self.tny[j - 1]), &inv);
            emit(half - j, &x, &y);
        }
        let (x, y) = add_pt(&cx, &cy, &Fe::splat(&self.tx[half]), &Fe::splat(&self.ty[half]), &self.inv[half]);
        self.cx = x;
        self.cy = y;
    }
}

#[inline(always)]
fn add_pt(ax: &Fe, ay: &Fe, bx: &Fe, by: &Fe, inv: &Fe) -> (Fe, Fe) {
    let l = mul(&sub(by, ay), inv);
    let x = sub(&sub(&sq(&l), ax), bx);
    let y = sub(&mul(&l, &sub(ax, &x)), ay);
    (x, y)
}

/// Keccak-256 of the 6 GLV candidates of a walked point in all lanes: `out[which][lane]`,
/// `which` as in `recover_glv_scalar` (bit 0 = −y, bits 1.. = power of β on x).
#[inline(always)]
pub fn glv_hashes(x: &Fe, y: &Fe, beta: &Fe, out: &mut [[[u8; 32]; LANES]; 6]) {
    let bx = mul(x, beta);
    // β²x = −x − βx (1 + β + β² = 0).
    let xs = [keccak_lanes(&canon(x)), keccak_lanes(&canon(&bx)), keccak_lanes(&canon(&neg(&addf(x, &bx))))];
    let ys = [keccak_lanes(&canon(y)), keccak_lanes(&canon(&neg(y)))];
    let mut lanes = [[0u64; 8]; 8];
    for (which, o) in out.iter_mut().enumerate() {
        let (xl, yl) = (&xs[which >> 1], &ys[which & 1]);
        for k in 0..4 {
            unsafe {
                _mm512_storeu_si512(lanes[k].as_mut_ptr() as *mut _, xl[k]);
                _mm512_storeu_si512(lanes[4 + k].as_mut_ptr() as *mut _, yl[k]);
            }
        }
        keccak256_x8(&lanes, o, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec_walk::{Affine, Walker};

    fn fe_words(w: [u64; 4]) -> FieldElement {
        fe_of(&w)
    }

    /// Every point of 2 batches in all 8 lanes, and the derived GLV coordinates and Keccak
    /// lanes, against the scalar walk and k256.
    #[test]
    fn matches_scalar_walk() {
        let beta_fe = *crate::glv::BETA;
        let beta = Fe::splat(&limbs52(&words_of(&beta_fe)));
        let starts: [ProjectivePoint; LANES] = core::array::from_fn(|l| {
            ProjectivePoint::GENERATOR * (Scalar::from(0x1234_5678_9abc_def0u64) * Scalar::from(l as u64 + 3))
        });
        let mut w8 = Walker8::new(&starts);
        let mut ws: Vec<Walker> = starts.iter().map(Walker::new).collect();
        let mut buf = Walker::new_batch_buffer();
        let mut want: Vec<Vec<Affine>> = vec![vec![]; LANES];
        let mut checked = 0;
        for _ in 0..2 {
            for (l, w) in ws.iter_mut().enumerate() {
                w.next_batch(&mut buf);
                want[l] = buf.to_vec();
            }
            w8.next_batch(|i, x, y| {
                let bx = mul(x, &beta);
                let got = [x, y, &bx, &neg(y), &neg(&addf(x, &bx))].map(to_lane_words);
                let mut kl = [[0u64; 8]; 4];
                let v = keccak_lanes(&canon(x));
                for k in 0..4 {
                    unsafe { _mm512_storeu_si512(kl[k].as_mut_ptr() as *mut _, v[k]) }
                }
                for l in 0..LANES {
                    let p = &want[l][i];
                    let (px, py) = (p.x.normalize(), p.y.normalize());
                    let expect = [px, py, px * &beta_fe, -py, px * &beta_fe * &beta_fe].map(|f| words_of(&f));
                    for (n, (g, e)) in got.iter().zip(&expect).enumerate() {
                        assert_eq!(g[l], *e, "value {n} lane {l} i {i}");
                    }
                    for k in 0..4 {
                        assert_eq!(kl[k][l], expect[0][3 - k].swap_bytes(), "keccak lane {k} lane {l} i {i}");
                    }
                    checked += 1;
                }
            });
        }
        assert_eq!(checked, 2 * LANES * BATCH);
    }

    /// Field ops on edge values (0, 1, p − 1, …) against k256.
    #[test]
    fn field_ops_edge_values() {
        let p1 = [0xFFFF_FFFE_FFFF_FC2Eu64, u64::MAX, u64::MAX, u64::MAX];
        let vals = [p1, [0; 4], [1, 0, 0, 0], [u64::MAX, 7, 0, 1 << 63], [C, 0, 0, 0], words_of(&crate::glv::BETA)];
        let want = |f: FieldElement| words_of(&f.normalize());
        for a in vals {
            for b in vals {
                let (fa, fb) = (Fe::splat(&limbs52(&a)), Fe::splat(&limbs52(&b)));
                let (ka, kb) = (fe_words(a), fe_words(b));
                assert_eq!(to_lane_words(&mul(&fa, &fb))[0], want(ka * &kb), "mul");
                assert_eq!(to_lane_words(&sub(&fa, &fb))[0], want(ka - &kb), "sub");
                assert_eq!(to_lane_words(&addf(&fa, &fb))[0], want(ka + &kb), "add");
                assert_eq!(to_lane_words(&neg(&fb))[0], want(-kb), "neg");
                assert_eq!(to_lane_words(&mul(&sub(&fa, &fb), &neg(&fb)))[0], want((ka - &kb) * &(-kb)), "chain");
            }
        }
    }
}
