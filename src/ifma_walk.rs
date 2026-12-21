//! 8 independent secp256k1 walks, one per AVX-512 lane, with field arithmetic in 5×52-bit
//! limbs on IFMA (vpmadd52{lo,hi}uq). Same algorithm and step table as [`crate::ec_walk`]:
//! each batch is `C ± j·G` around a centre with one Montgomery-batched inversion (per lane,
//! via k256).
//!
//! Lane `l` of every vector belongs to walk `l`, which is also message `l` of the 8-way
//! Keccak, so a walked point's 6 GLV candidates hash in 6 calls with no transposition.
//!
//! Limb invariant "W" (every op's output): limbs 0..3 < 2^52, limb 4 ≤ 2^48, so the value
//! is < 2^256 + 2^208 < 2p (weakly reduced). `mul` needs inputs in W.
//!
//! Compiled only when the target has AVX-512 IFMA and BW (`cfg(ifma)`, set by build.rs).
//! SAFETY of every `unsafe` block here: those features are enabled crate-wide, and loads
//! and stores go through 8-u64 arrays.
#![allow(clippy::needless_range_loop)]

use core::arch::x86_64::*;

use k256::{ProjectivePoint, Scalar};

use crate::ec_walk::{Affine, FieldElement, HALF, TABLE};
use crate::glv::{self, from_limbs, limbs};
use crate::keccak_x8::keccak256_x8;

/// Walks per thread (AVX-512 lanes).
pub const LANES: usize = 8;

type V = __m512i;

#[derive(Clone, Copy)]
struct Fe([V; 5]);

const M52: u64 = (1 << 52) - 1;
const M48: u64 = (1 << 48) - 1;
/// 2^256 ≡ C (mod p).
const C: u64 = glv::P_COMPLEMENT;
/// 2^260 ≡ R (mod p).
const R: u64 = C << 4;
/// 2p in limbs, each ≥ the matching W limb, so a + 2p − b never goes negative.
const TWO_P: [u64; 5] = [2 * ((1 << 52) - C), 2 * M52, 2 * M52, 2 * M52, 2 * M48];

#[inline(always)]
fn s(x: u64) -> V { unsafe { _mm512_set1_epi64(x as i64) } }
#[inline(always)]
fn and(a: V, m: u64) -> V { unsafe { _mm512_and_si512(a, s(m)) } }
#[inline(always)]
fn lo(acc: V, a: V, b: V) -> V { unsafe { _mm512_madd52lo_epu64(acc, a, b) } }
#[inline(always)]
fn hi(acc: V, a: V, b: V) -> V { unsafe { _mm512_madd52hi_epu64(acc, a, b) } }

/// Carries limbs 0..3 into 52 bits; limb 4 keeps the rest. Limbs must be < 2^63.
#[inline(always)]
fn carry(c: &mut [V; 5]) {
    unsafe {
        for k in 0..4 {
            c[k + 1] = _mm512_add_epi64(c[k + 1], _mm512_srli_epi64::<52>(c[k]));
            c[k] = and(c[k], M52);
        }
    }
}

/// Brings limbs (< 2^62, plus `extra_top` < 2^51 counting units of 2^256) into W.
#[inline(always)]
fn reduce(mut c: [V; 5], extra_top: V) -> Fe {
    unsafe {
        carry(&mut c);
        let top = _mm512_add_epi64(_mm512_srli_epi64::<48>(c[4]), extra_top);
        c[4] = and(c[4], M48);
        c[0] = lo(c[0], top, s(C));
        c[1] = hi(c[1], top, s(C));
        carry(&mut c);
        Fe(c)
    }
}

impl Fe {
    fn one() -> Self {
        Fe([s(1), s(0), s(0), s(0), s(0)])
    }

    /// Every lane = `fe`.
    fn splat(fe: &FieldElement) -> Self {
        Self::splat_limbs(&limbs52(&limbs(fe)))
    }

    fn splat_limbs(l: &[u64; 5]) -> Self {
        Fe(l.map(s))
    }
}

#[inline(always)]
fn mul(a: &Fe, b: &Fe) -> Fe {
    unsafe {
        let (a, b) = (&a.0, &b.0);
        let mut c = [s(0); 10];
        for i in 0..5 {
            for j in 0..5 {
                c[i + j] = lo(c[i + j], a[i], b[j]);
                c[i + j + 1] = hi(c[i + j + 1], a[i], b[j]);
            }
        }
        // Columns 5..9 to 52 bits (c9 < 2^45 + 2^5 since a4, b4 ≤ 2^48), then fold ×R.
        for k in 5..9 {
            c[k + 1] = _mm512_add_epi64(c[k + 1], _mm512_srli_epi64::<52>(c[k]));
            c[k] = and(c[k], M52);
        }
        let r = s(R);
        let mut c5 = s(0);
        for k in 5..10 {
            c[k - 5] = lo(c[k - 5], c[k], r);
            if k < 9 {
                c[k - 4] = hi(c[k - 4], c[k], r);
            } else {
                c5 = hi(c5, c[k], r);
            }
        }
        // c5 counts units of 2^260 = 16 · 2^256.
        reduce([c[0], c[1], c[2], c[3], c[4]], _mm512_slli_epi64::<4>(c5))
    }
}

#[inline(always)]
fn sub(a: &Fe, b: &Fe) -> Fe {
    unsafe {
        reduce(core::array::from_fn(|k| _mm512_sub_epi64(_mm512_add_epi64(a.0[k], s(TWO_P[k])), b.0[k])), s(0))
    }
}

#[inline(always)]
fn neg(b: &Fe) -> Fe {
    unsafe {
        reduce(core::array::from_fn(|k| _mm512_sub_epi64(s(TWO_P[k]), b.0[k])), s(0))
    }
}

#[inline(always)]
fn addf(a: &Fe, b: &Fe) -> Fe {
    unsafe {
        reduce(core::array::from_fn(|k| _mm512_add_epi64(a.0[k], b.0[k])), s(0))
    }
}

/// Fully reduced (< p).
#[inline(always)]
fn canon(a: &Fe) -> Fe {
    unsafe {
        let mut t = a.0;
        t[0] = _mm512_add_epi64(t[0], s(C));
        carry(&mut t);
        let ge_p = _mm512_test_epi64_mask(t[4], s(!M48));
        t[4] = and(t[4], M48);
        Fe(core::array::from_fn(|i| _mm512_mask_blend_epi64(ge_p, a.0[i], t[i])))
    }
}

/// 64-bit words, least significant first, of a canonical value.
#[inline(always)]
fn words(a: &Fe) -> [V; 4] {
    unsafe {
        let l = &a.0;
        [
            _mm512_or_si512(l[0], _mm512_slli_epi64::<52>(l[1])),
            _mm512_or_si512(_mm512_srli_epi64::<12>(l[1]), _mm512_slli_epi64::<40>(l[2])),
            _mm512_or_si512(_mm512_srli_epi64::<24>(l[2]), _mm512_slli_epi64::<28>(l[3])),
            _mm512_or_si512(_mm512_srli_epi64::<36>(l[3]), _mm512_slli_epi64::<16>(l[4])),
        ]
    }
}

/// Byte-reverses each u64 (`vpshufb` indexes within 128-bit lanes).
const BSWAP64: [u8; 64] = {
    let mut t = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        t[i] = (i & 8) as u8 + 7 - (i & 7) as u8;
        i += 1;
    }
    t
};

/// Keccak lanes 0..4 of the big-endian encoding of a canonical value.
#[inline(always)]
fn keccak_lanes(a: &Fe) -> [V; 4] {
    unsafe {
        let w = words(a);
        let idx = _mm512_loadu_si512(BSWAP64.as_ptr() as *const _);
        [w[3], w[2], w[1], w[0]].map(|v| _mm512_shuffle_epi8(v, idx))
    }
}

/// Per-lane little-endian words of a value: `out[lane][k]`.
fn to_lane_words(a: &Fe) -> [[u64; 4]; LANES] {
    let w = words(&canon(a));
    let mut t = [[0u64; LANES]; 4];
    for k in 0..4 {
        unsafe { _mm512_storeu_si512(t[k].as_mut_ptr() as *mut _, w[k]) }
    }
    core::array::from_fn(|lane| core::array::from_fn(|k| t[k][lane]))
}

fn from_lane_words(w: &[[u64; 4]; LANES]) -> Fe {
    let limbs: [[u64; 5]; LANES] = core::array::from_fn(|lane| limbs52(&w[lane]));
    Fe(core::array::from_fn(|k| {
        let col: [u64; LANES] = core::array::from_fn(|lane| limbs[lane][k]);
        unsafe { _mm512_loadu_si512(col.as_ptr() as *const _) }
    }))
}

/// 5×52-bit limbs of little-endian 64-bit words.
fn limbs52(w: &[u64; 4]) -> [u64; 5] {
    [
        w[0] & M52,
        (w[0] >> 52 | w[1] << 12) & M52,
        (w[1] >> 40 | w[2] << 24) & M52,
        (w[2] >> 28 | w[3] << 36) & M52,
        w[3] >> 16,
    ]
}

/// Per-lane inversion through k256 (8 per batch, negligible).
fn invert8(a: &Fe) -> Fe {
    let w = to_lane_words(a);
    from_lane_words(&core::array::from_fn(|lane| {
        let inv = from_limbs(&w[lane]).invert_vartime();
        limbs(&inv.into_option().expect("walk collided with a small multiple of G"))
    }))
}

/// The ±j·G walk state of 8 lanes.
struct Walk {
    cx: Fe,
    cy: Fe,
    /// `TABLE` as limbs: x, y and −y.
    tx: Vec<[u64; 5]>,
    ty: Vec<[u64; 5]>,
    tny: Vec<[u64; 5]>,
    inv: Vec<Fe>,
}

impl Walk {
    /// Lane `l` begins at `starts[l]` (offset 0).
    fn new(starts: &[ProjectivePoint; LANES]) -> Self {
        let table = |f: fn(&Affine) -> FieldElement| -> Vec<[u64; 5]> {
            TABLE.iter().map(|a| limbs52(&limbs(&f(a)))).collect()
        };
        let half_g = ProjectivePoint::GENERATOR * Scalar::from(HALF as u64);
        let centers = starts.map(|p| Affine::from_point(&(p + half_g).to_affine()));
        Self {
            cx: from_lane_words(&centers.map(|c| limbs(&c.x))),
            cy: from_lane_words(&centers.map(|c| limbs(&c.y))),
            tx: table(|a| a.x),
            ty: table(|a| a.y),
            tny: table(|a| -a.y),
            inv: vec![Fe::one(); HALF + 1],
        }
    }

    /// Calls `emit(i, x, y)` for `start + (k·BATCH + i)·G` in every lane on the k-th call
    /// (k from 0), in no particular order of `i`. `x` and `y` are in W.
    #[inline(always)]
    fn next_batch(&mut self, mut emit: impl FnMut(usize, &Fe, &Fe)) {
        let (cx, cy) = (self.cx, self.cy);
        let mut acc = Fe::one();
        for j in 0..=HALF {
            self.inv[j] = acc;
            acc = mul(&acc, &sub(&Fe::splat_limbs(&self.tx[j]), &cx));
        }
        let mut ai = invert8(&acc);
        for j in (0..=HALF).rev() {
            let d = sub(&Fe::splat_limbs(&self.tx[j]), &cx);
            self.inv[j] = mul(&self.inv[j], &ai);
            ai = mul(&ai, &d);
        }
        emit(HALF, &cx, &cy);
        for j in 1..=HALF {
            let qx = Fe::splat_limbs(&self.tx[j - 1]);
            let inv = self.inv[j - 1];
            if j < HALF {
                let (x, y) = add_pt(&cx, &cy, &qx, &Fe::splat_limbs(&self.ty[j - 1]), &inv);
                emit(HALF + j, &x, &y);
            }
            let (x, y) = add_pt(&cx, &cy, &qx, &Fe::splat_limbs(&self.tny[j - 1]), &inv);
            emit(HALF - j, &x, &y);
        }
        let step = (Fe::splat_limbs(&self.tx[HALF]), Fe::splat_limbs(&self.ty[HALF]));
        (self.cx, self.cy) = add_pt(&cx, &cy, &step.0, &step.1, &self.inv[HALF]);
    }
}

#[inline(always)]
fn add_pt(ax: &Fe, ay: &Fe, bx: &Fe, by: &Fe, inv: &Fe) -> (Fe, Fe) {
    let l = mul(&sub(by, ay), inv);
    let x = sub(&sub(&mul(&l, &l), ax), bx);
    let y = sub(&mul(&l, &sub(ax, &x)), ay);
    (x, y)
}

/// 8 walks whose points are hashed as GLV candidates.
pub struct Walker8 {
    walk: Walk,
    beta: Fe,
    hashes: [[[u8; 32]; LANES]; glv::PER_POINT],
}

impl Walker8 {
    /// Lane `l` begins at `starts[l]` (offset 0).
    pub fn new(starts: &[ProjectivePoint; LANES]) -> Self {
        Self { walk: Walk::new(starts), beta: Fe::splat(&glv::BETA), hashes: [[[0; 32]; LANES]; glv::PER_POINT] }
    }

    /// Hashes the next batch: calls `f(lane, i, which, digest)` for every candidate of
    /// `start + (k·BATCH + i)·G` on the k-th call, `which` as in `recover_glv_scalar`
    /// (bit 0 = −y, bits 1.. = power of β on x). Returns true, ending the batch early,
    /// once `f` does.
    #[inline(always)]
    pub fn next_hashes(&mut self, mut f: impl FnMut(usize, usize, u8, &[u8; 32]) -> bool) -> bool {
        let (beta, hashes) = (&self.beta, &mut self.hashes);
        let mut stop = false;
        self.walk.next_batch(|i, x, y| {
            if stop {
                return;
            }
            glv_hashes(x, y, beta, hashes);
            for (which, lane_hashes) in hashes.iter().enumerate() {
                for (lane, hash) in lane_hashes.iter().enumerate() {
                    if f(lane, i, which as u8, hash) {
                        stop = true;
                        return;
                    }
                }
            }
        });
        stop
    }
}

/// Keccak-256 of the 6 GLV candidates of a walked point in all lanes: `out[which][lane]`.
#[inline(always)]
fn glv_hashes(x: &Fe, y: &Fe, beta: &Fe, out: &mut [[[u8; 32]; LANES]; glv::PER_POINT]) {
    let bx = mul(x, beta);
    // β²x = −x − βx (1 + β + β² = 0).
    let xs = [keccak_lanes(&canon(x)), keccak_lanes(&canon(&bx)), keccak_lanes(&canon(&neg(&addf(x, &bx))))];
    let ys = [keccak_lanes(&canon(y)), keccak_lanes(&canon(&neg(y)))];
    let mut lanes = [[0u64; LANES]; 8];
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
    use crate::ec_walk::{BATCH, Walker};

    /// Every point of 2 batches in all 8 lanes, and the derived GLV coordinates and Keccak
    /// lanes, against the scalar walk and k256.
    #[test]
    fn matches_scalar_walk() {
        let beta_fe = *glv::BETA;
        let beta = Fe::splat(&beta_fe);
        let starts: [ProjectivePoint; LANES] = core::array::from_fn(|l| {
            ProjectivePoint::GENERATOR * (Scalar::from(0x1234_5678_9abc_def0u64) * Scalar::from(l as u64 + 3))
        });
        let mut w8 = Walk::new(&starts);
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
                let mut kl = [[0u64; LANES]; 4];
                let v = keccak_lanes(&canon(x));
                for k in 0..4 {
                    unsafe { _mm512_storeu_si512(kl[k].as_mut_ptr() as *mut _, v[k]) }
                }
                for l in 0..LANES {
                    let p = &want[l][i];
                    let (px, py) = (p.x.normalize(), p.y.normalize());
                    let expect = [px, py, px * &beta_fe, -py, px * &beta_fe * &beta_fe].map(|f| limbs(&f));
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
        let p = glv::P;
        let vals = [[p[0] - 1, p[1], p[2], p[3]], [0; 4], [1, 0, 0, 0], [u64::MAX, 7, 0, 1 << 63], [C, 0, 0, 0], limbs(&glv::BETA)];
        let want = |f: FieldElement| limbs(&f.normalize());
        for a in vals {
            for b in vals {
                let (fa, fb) = (Fe::splat_limbs(&limbs52(&a)), Fe::splat_limbs(&limbs52(&b)));
                let (ka, kb) = (from_limbs(&a), from_limbs(&b));
                assert_eq!(to_lane_words(&mul(&fa, &fb))[0], want(ka * &kb), "mul");
                assert_eq!(to_lane_words(&sub(&fa, &fb))[0], want(ka - &kb), "sub");
                assert_eq!(to_lane_words(&addf(&fa, &fb))[0], want(ka + &kb), "add");
                assert_eq!(to_lane_words(&neg(&fb))[0], want(-kb), "neg");
                assert_eq!(to_lane_words(&mul(&sub(&fa, &fb), &neg(&fb)))[0], want((ka - &kb) * &(-kb)), "chain");
            }
        }
    }
}
