//! 8-way AVX-512 Keccak-256 for 64-byte messages (uncompressed pubkey x‖y).
//!
//! Each zmm register holds the same state lane for 8 independent messages, so one
//! permutation hashes 8 pubkeys. Input comes as lanes (`[lane][message]`), so the
//! state loads without gathers. Theta's `D[x]` folds into one 3-way XOR per lane, and
//! the last round computes only the 4 output lanes. Falls back to `keccak-asm` without
//! AVX-512F.
use core::arch::x86_64::*;

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

macro_rules! rol { ($v:expr, 0) => { $v }; ($v:expr, $n:literal) => { _mm512_rol_epi64::<$n>($v) }; }
macro_rules! x3 { ($a:expr,$b:expr,$c:expr) => { _mm512_ternarylogic_epi64::<0x96>($a, $b, $c) } }
macro_rules! chi { ($x:expr,$y:expr,$z:expr) => { _mm512_ternarylogic_epi64::<0xD2>($x, $y, $z) } }

use keccak_asm::Keccak256;

/// Whether the AVX-512 path can run on this CPU.
#[cfg_attr(ifma, allow(dead_code))] // the IFMA walk implies AVX-512F
pub fn simd_available() -> bool {
    is_x86_feature_detected!("avx512f")
}

/// Keccak-256 of 8 messages of 64 bytes each. `lanes[j][m]` is the little-endian u64 at
/// bytes `8j..8j+8` of message `m`; digest `m` goes to `out[m]`. `simd` must come from
/// [`simd_available`].
#[inline]
pub fn keccak256_x8(lanes: &[[u64; 8]; 8], out: &mut [[u8; 32]; 8], simd: bool) {
    if simd {
        // SAFETY: caller checked AVX-512F via `simd_available`.
        unsafe { keccak256_x8_avx512(lanes, out) }
    } else {
        for (m, o) in out.iter_mut().enumerate() {
            let words: [u64; 8] = core::array::from_fn(|j| lanes[j][m].to_le());
            // SAFETY: [u64; 8] and [u8; 64] have the same size; any bytes are valid u8.
            let msg: [u8; 64] = unsafe { core::mem::transmute(words) };
            *o = Keccak256::digest(msg).into();
        }
    }
}

/// `[lane][message]` layout of 8 byte messages (tests and benches).
#[allow(dead_code)]
pub fn lanes_from_msgs(msgs: &[[u8; 64]; 8]) -> [[u64; 8]; 8] {
    core::array::from_fn(|j| core::array::from_fn(|m| u64::from_le_bytes(msgs[m][8 * j..8 * j + 8].try_into().unwrap())))
}

/// # Safety
/// Requires AVX-512F.
#[target_feature(enable = "avx512f")]
unsafe fn keccak256_x8_avx512(lanes: &[[u64; 8]; 8], out: &mut [[u8; 32]; 8]) {
    unsafe {
        let ld = |j: usize| _mm512_loadu_si512(lanes[j].as_ptr() as *const _);
        let z = _mm512_setzero_si512();
        let (mut a00, mut a01, mut a02, mut a03, mut a04) = (ld(0), ld(1), ld(2), ld(3), ld(4));
        let (mut a05, mut a06, mut a07) = (ld(5), ld(6), ld(7));
        // pad10*1 for rate 136: 0x01 at byte 64 (lane 8), 0x80 at byte 135 (lane 16).
        let mut a08 = _mm512_set1_epi64(0x01);
        let mut a16 = _mm512_set1_epi64(0x8000000000000000u64 as i64);
        let (mut a09, mut a10, mut a11, mut a12, mut a13, mut a14, mut a15) = (z, z, z, z, z, z, z);
        let (mut a17, mut a18, mut a19, mut a20, mut a21, mut a22, mut a23, mut a24) = (z, z, z, z, z, z, z, z);
        for &rc in &RC[..23] {
            let c0 = x3!(x3!(a00, a05, a10), a15, a20);
            let c1 = x3!(x3!(a01, a06, a11), a16, a21);
            let c2 = x3!(x3!(a02, a07, a12), a17, a22);
            let c3 = x3!(x3!(a03, a08, a13), a18, a23);
            let c4 = x3!(x3!(a04, a09, a14), a19, a24);
            let (r0, r1, r2, r3, r4) = (rol!(c0, 1), rol!(c1, 1), rol!(c2, 1), rol!(c3, 1), rol!(c4, 1));
            // A[x] ^ D[x], D[x] = C[x-1] ^ rol(C[x+1], 1)
            macro_rules! t0 { ($a:expr) => { x3!($a, c4, r1) } }
            macro_rules! t1 { ($a:expr) => { x3!($a, c0, r2) } }
            macro_rules! t2 { ($a:expr) => { x3!($a, c1, r3) } }
            macro_rules! t3 { ($a:expr) => { x3!($a, c2, r4) } }
            macro_rules! t4 { ($a:expr) => { x3!($a, c3, r0) } }
            let b00 = t0!(a00);
            let b01 = rol!(t1!(a06), 44);
            let b02 = rol!(t2!(a12), 43);
            let b03 = rol!(t3!(a18), 21);
            let b04 = rol!(t4!(a24), 14);
            let b05 = rol!(t3!(a03), 28);
            let b06 = rol!(t4!(a09), 20);
            let b07 = rol!(t0!(a10), 3);
            let b08 = rol!(t1!(a16), 45);
            let b09 = rol!(t2!(a22), 61);
            let b10 = rol!(t1!(a01), 1);
            let b11 = rol!(t2!(a07), 6);
            let b12 = rol!(t3!(a13), 25);
            let b13 = rol!(t4!(a19), 8);
            let b14 = rol!(t0!(a20), 18);
            let b15 = rol!(t4!(a04), 27);
            let b16 = rol!(t0!(a05), 36);
            let b17 = rol!(t1!(a11), 10);
            let b18 = rol!(t2!(a17), 15);
            let b19 = rol!(t3!(a23), 56);
            let b20 = rol!(t2!(a02), 62);
            let b21 = rol!(t3!(a08), 55);
            let b22 = rol!(t4!(a14), 39);
            let b23 = rol!(t0!(a15), 41);
            let b24 = rol!(t1!(a21), 2);
            a00 = chi!(b00, b01, b02); a01 = chi!(b01, b02, b03); a02 = chi!(b02, b03, b04); a03 = chi!(b03, b04, b00); a04 = chi!(b04, b00, b01);
            a05 = chi!(b05, b06, b07); a06 = chi!(b06, b07, b08); a07 = chi!(b07, b08, b09); a08 = chi!(b08, b09, b05); a09 = chi!(b09, b05, b06);
            a10 = chi!(b10, b11, b12); a11 = chi!(b11, b12, b13); a12 = chi!(b12, b13, b14); a13 = chi!(b13, b14, b10); a14 = chi!(b14, b10, b11);
            a15 = chi!(b15, b16, b17); a16 = chi!(b16, b17, b18); a17 = chi!(b17, b18, b19); a18 = chi!(b18, b19, b15); a19 = chi!(b19, b15, b16);
            a20 = chi!(b20, b21, b22); a21 = chi!(b21, b22, b23); a22 = chi!(b22, b23, b24); a23 = chi!(b23, b24, b20); a24 = chi!(b24, b20, b21);
            a00 = _mm512_xor_si512(a00, _mm512_set1_epi64(rc as i64));
        }
        // Last round: only output lanes 0..4 (plane y = 0) are needed.
        let c0 = x3!(x3!(a00, a05, a10), a15, a20);
        let c1 = x3!(x3!(a01, a06, a11), a16, a21);
        let c2 = x3!(x3!(a02, a07, a12), a17, a22);
        let c3 = x3!(x3!(a03, a08, a13), a18, a23);
        let c4 = x3!(x3!(a04, a09, a14), a19, a24);
        let b00 = x3!(a00, c4, rol!(c1, 1));
        let b01 = rol!(x3!(a06, c0, rol!(c2, 1)), 44);
        let b02 = rol!(x3!(a12, c1, rol!(c3, 1)), 43);
        let b03 = rol!(x3!(a18, c2, rol!(c4, 1)), 21);
        let b04 = rol!(x3!(a24, c3, rol!(c0, 1)), 14);
        let o = [
            _mm512_xor_si512(chi!(b00, b01, b02), _mm512_set1_epi64(RC[23] as i64)),
            chi!(b01, b02, b03),
            chi!(b02, b03, b04),
            chi!(b03, b04, b00),
        ];
        let mut tmp = [[0u64; 8]; 4];
        for j in 0..4 { _mm512_storeu_si512(tmp[j].as_mut_ptr() as *mut _, o[j]); }
        for m in 0..8 {
            for j in 0..4 { out[m][8 * j..8 * j + 8].copy_from_slice(&tmp[j][m].to_le_bytes()); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            for simd in [false, simd_available()] {
                let mut out = [[0u8; 32]; 8];
                keccak256_x8(&lanes, &mut out, simd);
                for (m, o) in msgs.iter().zip(&out) {
                    let want: [u8; 32] = Keccak256::digest(m).into();
                    assert_eq!(*o, want, "round {round} simd={simd}");
                }
            }
        }
    }
}
