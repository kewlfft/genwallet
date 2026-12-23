//! 8-way SIMD Keccak-256 for 64-byte messages (uncompressed pubkey x‖y).
//!
//! Each vector holds the same state lane for several independent messages: 8 per zmm
//! (AVX-512F), 4 per ymm (AVX2, two passes). Input comes as lanes (`[lane][message]`), so
//! the state loads without gathers. The last round computes only the 4 output lanes.
//! The backend is chosen at build time from the target's features (AVX2 is required).

use core::arch::x86_64::*;

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

/// Digest words 1..4 (little-endian u64s) to look for: wanted bits, then the mask of the bits
/// that count (wanted bits lie inside it).
pub type Filter = [[u64; 3]; 2];

/// Keccak-256 of 8 messages of 64 bytes each. `lanes[j][m]` is the little-endian u64 at
/// bytes `8j..8j+8` of message `m`. Bit m of the result: digest `m` passes `filter`; if any does,
/// all digests are written to `out`. Uses the fastest backend
/// the build target has (`target-cpu=native`): AVX-512F, else AVX2.
#[inline]
pub fn keccak256_x8(lanes: &[[u64; 8]; 8], filter: &Filter, out: &mut [[u8; 32]; 8]) -> u8 {
    #[cfg(target_feature = "avx512f")]
    return keccak256_x8_avx512(lanes, filter, out);
    #[cfg(not(target_feature = "avx512f"))]
    keccak256_x8_avx2(lanes, filter, out)
}

/// Keccak-f[1600] on a state whose first 8 lanes are `$ld(j)` and the rest the 64-byte
/// message padding, minus the last round's unused lanes; evaluates to output lanes 0..4.
/// The vector ops are macros: `$x3` 3-way XOR, `$chi` a ^ (~b & c), `$rol` rotate left,
/// `$splat` broadcast, and `$td(a, c[x-1], rol(c[x+1], 1), d[x])` = a ^ d[x] (whichever
/// operands are cheaper on the target).
macro_rules! keccak_f {
    ($ld:expr, $splat:ident, $x3:ident, $chi:ident, $rol:ident, $td:ident) => {{
        let z = $splat!(0);
        let (mut a00, mut a01, mut a02, mut a03, mut a04) = ($ld(0), $ld(1), $ld(2), $ld(3), $ld(4));
        let (mut a05, mut a06, mut a07) = ($ld(5), $ld(6), $ld(7));
        // pad10*1 for rate 136: 0x01 at byte 64 (lane 8), 0x80 at byte 135 (lane 16).
        let mut a08 = $splat!(0x01);
        let mut a16 = $splat!(0x8000000000000000u64);
        let (mut a09, mut a10, mut a11, mut a12, mut a13, mut a14, mut a15) = (z, z, z, z, z, z, z);
        let (mut a17, mut a18, mut a19, mut a20, mut a21, mut a22, mut a23, mut a24) = (z, z, z, z, z, z, z, z);
        // chi on one row of 5 lanes.
        macro_rules! chi5 { ($b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr) => {
            ($chi!($b0, $b1, $b2), $chi!($b1, $b2, $b3), $chi!($b2, $b3, $b4), $chi!($b3, $b4, $b0), $chi!($b4, $b0, $b1))
        } }
        macro_rules! round { ($rc:expr) => {{
            let c0 = $x3!($x3!(a00, a05, a10), a15, a20);
            let c1 = $x3!($x3!(a01, a06, a11), a16, a21);
            let c2 = $x3!($x3!(a02, a07, a12), a17, a22);
            let c3 = $x3!($x3!(a03, a08, a13), a18, a23);
            let c4 = $x3!($x3!(a04, a09, a14), a19, a24);
            let (r0, r1, r2, r3, r4) = ($rol!(c0, 1), $rol!(c1, 1), $rol!(c2, 1), $rol!(c3, 1), $rol!(c4, 1));
            // D[x] = C[x-1] ^ rol(C[x+1], 1); unused (and dropped) where $td fuses it.
            #[allow(unused_variables)]
            let (d0, d1, d2, d3, d4) = ($x3!(c4, r1, z), $x3!(c0, r2, z), $x3!(c1, r3, z), $x3!(c2, r4, z), $x3!(c3, r0, z));
            macro_rules! t0 { ($a:expr) => { $td!($a, c4, r1, d0) } }
            macro_rules! t1 { ($a:expr) => { $td!($a, c0, r2, d1) } }
            macro_rules! t2 { ($a:expr) => { $td!($a, c1, r3, d2) } }
            macro_rules! t3 { ($a:expr) => { $td!($a, c2, r4, d3) } }
            macro_rules! t4 { ($a:expr) => { $td!($a, c3, r0, d4) } }
            // theta apply + rho + pi: B[y][2x+3y] = rot(A[x][y]^D[x], r[x][y]), then chi on each
            // row as soon as its 5 lanes exist (a better schedule: ~9% faster on AVX-512, AVX2
            // neutral). Old lanes are read by later rows, so the new ones wait in e00..e24.
            let b00 = t0!(a00);
            let b01 = $rol!(t1!(a06), 44);
            let b02 = $rol!(t2!(a12), 43);
            let b03 = $rol!(t3!(a18), 21);
            let b04 = $rol!(t4!(a24), 14);
            let (e00, e01, e02, e03, e04) = chi5!(b00, b01, b02, b03, b04);
            let b05 = $rol!(t3!(a03), 28);
            let b06 = $rol!(t4!(a09), 20);
            let b07 = $rol!(t0!(a10), 3);
            let b08 = $rol!(t1!(a16), 45);
            let b09 = $rol!(t2!(a22), 61);
            let (e05, e06, e07, e08, e09) = chi5!(b05, b06, b07, b08, b09);
            let b10 = $rol!(t1!(a01), 1);
            let b11 = $rol!(t2!(a07), 6);
            let b12 = $rol!(t3!(a13), 25);
            let b13 = $rol!(t4!(a19), 8);
            let b14 = $rol!(t0!(a20), 18);
            let (e10, e11, e12, e13, e14) = chi5!(b10, b11, b12, b13, b14);
            let b15 = $rol!(t4!(a04), 27);
            let b16 = $rol!(t0!(a05), 36);
            let b17 = $rol!(t1!(a11), 10);
            let b18 = $rol!(t2!(a17), 15);
            let b19 = $rol!(t3!(a23), 56);
            let (e15, e16, e17, e18, e19) = chi5!(b15, b16, b17, b18, b19);
            let b20 = $rol!(t2!(a02), 62);
            let b21 = $rol!(t3!(a08), 55);
            let b22 = $rol!(t4!(a14), 39);
            let b23 = $rol!(t0!(a15), 41);
            let b24 = $rol!(t1!(a21), 2);
            let (e20, e21, e22, e23, e24) = chi5!(b20, b21, b22, b23, b24);
            (a00, a01, a02, a03, a04, a05, a06, a07, a08, a09, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24) =
                (e00, e01, e02, e03, e04, e05, e06, e07, e08, e09, e10, e11, e12, e13, e14, e15, e16, e17, e18, e19, e20, e21, e22, e23, e24);
            a00 = $x3!(a00, $splat!($rc), z);
        }} }
        // Apart, so that the compiler drops the work on the 15 lanes that are still zero.
        round!(RC[0]);
        for &rc in &RC[1..23] {
            round!(rc);
        }
        // Last round: only output lanes 0..4 (plane y = 0) are needed.
        let c0 = $x3!($x3!(a00, a05, a10), a15, a20);
        let c1 = $x3!($x3!(a01, a06, a11), a16, a21);
        let c2 = $x3!($x3!(a02, a07, a12), a17, a22);
        let c3 = $x3!($x3!(a03, a08, a13), a18, a23);
        let c4 = $x3!($x3!(a04, a09, a14), a19, a24);
        let b00 = $x3!(a00, c4, $rol!(c1, 1));
        let b01 = $rol!($x3!(a06, c0, $rol!(c2, 1)), 44);
        let b02 = $rol!($x3!(a12, c1, $rol!(c3, 1)), 43);
        let b03 = $rol!($x3!(a18, c2, $rol!(c4, 1)), 21);
        let b04 = $rol!($x3!(a24, c3, $rol!(c0, 1)), 14);
        let (o0, o1, o2, o3, _) = chi5!(b00, b01, b02, b03, b04);
        [$x3!(o0, $splat!(RC[23]), z), o1, o2, o3]
    }};
}

/// [`keccak256_x8`] on AVX-512F, 8 messages per zmm.
#[cfg(target_feature = "avx512f")]
fn keccak256_x8_avx512(lanes: &[[u64; 8]; 8], filter: &Filter, out: &mut [[u8; 32]; 8]) -> u8 {
    // SAFETY: the build target has AVX-512F; loads and stores go through 8-u64 arrays.
    unsafe {
        macro_rules! splat { ($v:expr) => { _mm512_set1_epi64($v as i64) } }
        macro_rules! x3 { ($a:expr, $b:expr, $c:expr) => { _mm512_ternarylogic_epi64::<0x96>($a, $b, $c) } }
        macro_rules! chi { ($a:expr, $b:expr, $c:expr) => { _mm512_ternarylogic_epi64::<0xD2>($a, $b, $c) } }
        macro_rules! rol { ($v:expr, $n:literal) => { _mm512_rol_epi64::<$n>($v) } }
        // One ternlog: A[x] ^ C[x-1] ^ rol(C[x+1], 1).
        macro_rules! td { ($a:expr, $cp:expr, $rn:expr, $d:expr) => { x3!($a, $cp, $rn) } }
        let o = keccak_f!(|j: usize| _mm512_loadu_si512(lanes[j].as_ptr() as *const _), splat, x3, chi, rol, td);
        // (digest & mask) ^ want, all words ORed: zero where the digest passes.
        let [want, mask] = filter;
        let miss = |k: usize| _mm512_ternarylogic_epi64::<0x6A>(o[k + 1], splat!(mask[k]), splat!(want[k]));
        let miss = _mm512_ternarylogic_epi64::<0xFE>(miss(0), miss(1), miss(2));
        let hits = _mm512_testn_epi64_mask(miss, miss);
        if hits == 0 {
            return 0;
        }
        let mut tmp = [[0u64; 8]; 4];
        for j in 0..4 {
            _mm512_storeu_si512(tmp[j].as_mut_ptr() as *mut _, o[j]);
        }
        for m in 0..8 {
            for j in 0..4 {
                out[m][8 * j..8 * j + 8].copy_from_slice(&tmp[j][m].to_le_bytes());
            }
        }
        hits
    }
}

/// Byte shuffles for rotations by 8 and 56: one vpshufb instead of shift, shift, or.
const ROT8: [u8; 32] = [7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14, 7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14];
const ROT56: [u8; 32] = [1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8, 1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8];

/// [`keccak256_x8`] on AVX2: two passes of 4 messages per ymm.
#[cfg_attr(target_feature = "avx512f", allow(dead_code))] // tests and the bench
pub fn keccak256_x8_avx2(lanes: &[[u64; 8]; 8], filter: &Filter, out: &mut [[u8; 32]; 8]) -> u8 {
    x4_avx2(lanes, 0, filter, out) | x4_avx2(lanes, 4, filter, out) << 4
}

/// Hashes messages `first..first + 4` into `out[first..first + 4]`.
#[inline(always)]
fn x4_avx2(lanes: &[[u64; 8]; 8], first: usize, filter: &Filter, out: &mut [[u8; 32]; 8]) -> u8 {
    // SAFETY: the build target has AVX2; loads and stores go through 4-u64 slices.
    unsafe {
        let r8 = _mm256_loadu_si256(ROT8.as_ptr() as *const _);
        let r56 = _mm256_loadu_si256(ROT56.as_ptr() as *const _);
        macro_rules! splat { ($v:expr) => { _mm256_set1_epi64x($v as i64) } }
        macro_rules! x3 { ($a:expr, $b:expr, $c:expr) => { _mm256_xor_si256(_mm256_xor_si256($a, $b), $c) } }
        macro_rules! chi { ($a:expr, $b:expr, $c:expr) => { _mm256_xor_si256($a, _mm256_andnot_si256($b, $c)) } }
        macro_rules! rol {
            ($v:expr, 8) => { _mm256_shuffle_epi8($v, r8) };
            ($v:expr, 56) => { _mm256_shuffle_epi8($v, r56) };
            ($v:expr, $n:literal) => { _mm256_or_si256(_mm256_slli_epi64::<$n>($v), _mm256_srli_epi64::<{ 64 - $n }>($v)) };
        }
        // D[x] once per column, then one XOR per lane.
        macro_rules! td { ($a:expr, $cp:expr, $rn:expr, $d:expr) => { _mm256_xor_si256($a, $d) } }
        let o = keccak_f!(|j: usize| _mm256_loadu_si256(lanes[j][first..].as_ptr() as *const _), splat, x3, chi, rol, td);
        // As in keccak256_x8_avx512.
        let [want, mask] = filter;
        let miss = |k: usize| _mm256_xor_si256(_mm256_and_si256(o[k + 1], splat!(mask[k])), splat!(want[k]));
        let miss = _mm256_or_si256(_mm256_or_si256(miss(0), miss(1)), miss(2));
        let hits = _mm256_movemask_pd(_mm256_castsi256_pd(_mm256_cmpeq_epi64(miss, _mm256_setzero_si256()))) as u8;
        if hits == 0 {
            return 0;
        }
        let mut tmp = [[0u64; 4]; 4];
        for j in 0..4 {
            _mm256_storeu_si256(tmp[j].as_mut_ptr() as *mut _, o[j]);
        }
        for m in 0..4 {
            for j in 0..4 {
                out[first + m][8 * j..8 * j + 8].copy_from_slice(&tmp[j][m].to_le_bytes());
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keccak_asm::Keccak256;

    /// `[lane][message]` layout of 8 byte messages.
    fn lanes_from_msgs(msgs: &[[u8; 64]; 8]) -> [[u64; 8]; 8] {
        core::array::from_fn(|j| core::array::from_fn(|m| u64::from_le_bytes(msgs[m][8 * j..8 * j + 8].try_into().unwrap())))
    }

    #[test]
    fn matches_keccak_asm() {
        let mut msgs = [[0u8; 64]; 8];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for round in 0..256 {
            for m in msgs.iter_mut() {
                for b in m.iter_mut() {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *b = state as u8;
                }
            }
            let lanes = lanes_from_msgs(&msgs);
            let backends: [(&str, fn(&[[u64; 8]; 8], &Filter, &mut [[u8; 32]; 8]) -> u8); 2] =
                [("build", keccak256_x8), ("avx2", keccak256_x8_avx2)];
            for (name, hash) in backends {
                let mut out = [[0u8; 32]; 8];
                assert_eq!(hash(&lanes, &[[0; 3]; 2], &mut out), 0xff);
                for (m, o) in msgs.iter().zip(&out) {
                    let want: [u8; 32] = Keccak256::digest(m).into();
                    assert_eq!(*o, want, "round {round} {name}");
                }
                // Only digest m passes a filter for one of its words; a filter no digest has misses.
                for (m, k) in (0..8).flat_map(|m| (0..3).map(move |k| (m, k))) {
                    let word = u64::from_le_bytes(out[m][8 * k + 8..8 * k + 16].try_into().unwrap());
                    let mut filter = [[0; 3]; 2];
                    (filter[0][k], filter[1][k]) = (word, u64::MAX);
                    assert_eq!(hash(&lanes, &filter, &mut [[0; 32]; 8]), 1 << m, "round {round} {name} word {k}");
                    filter[0][k] ^= 1;
                    assert_eq!(hash(&lanes, &filter, &mut [[0; 32]; 8]), 0, "round {round} {name} word {k}");
                }
            }
        }
    }
}
