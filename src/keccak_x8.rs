//! 8-way AVX-512 Keccak-256 for 64-byte messages (uncompressed pubkey x‖y).
//!
//! Each zmm register holds the same state lane for 8 independent messages, so one
//! permutation hashes 8 pubkeys. Falls back to `keccak-asm` without AVX-512F.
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

use keccak_asm::Keccak256;

/// Whether the AVX-512 path can run on this CPU.
pub fn simd_available() -> bool {
    is_x86_feature_detected!("avx512f")
}

/// Keccak-256 of 8 messages of 64 bytes each. `simd` must come from [`simd_available`].
#[inline]
pub fn keccak256_x8(msgs: &[[u8; 64]; 8], out: &mut [[u8; 32]; 8], simd: bool) {
    if simd {
        // SAFETY: caller checked AVX-512F via `simd_available`.
        unsafe { keccak256_x8_avx512(msgs, out) }
    } else {
        for (m, o) in msgs.iter().zip(out.iter_mut()) {
            *o = Keccak256::digest(m).into();
        }
    }
}

/// # Safety
/// Requires AVX-512F.
#[target_feature(enable = "avx512f")]
unsafe fn keccak256_x8_avx512(msgs: &[[u8; 64]; 8], out: &mut [[u8; 32]; 8]) {
    unsafe {
        // Lane j of message m is the little-endian u64 at msgs[m][8j..]; 64 bytes = 8 lanes,
        // then pad10*1 for rate 136: 0x01 at byte 64 (lane 8), 0x80 at byte 135 (lane 16).
        let mut a = [_mm512_setzero_si512(); 25];
        let base = msgs.as_ptr() as *const i64;
        let vidx = _mm512_setr_epi64(0, 8, 16, 24, 32, 40, 48, 56);
        for j in 0..8 {
            a[j] = _mm512_i64gather_epi64::<8>(vidx, base.add(j));
        }
        a[8] = _mm512_set1_epi64(0x01);
        a[16] = _mm512_set1_epi64(0x8000000000000000u64 as i64);
        let [mut a00, mut a01, mut a02, mut a03, mut a04,
             mut a05, mut a06, mut a07, mut a08, mut a09,
             mut a10, mut a11, mut a12, mut a13, mut a14,
             mut a15, mut a16, mut a17, mut a18, mut a19,
             mut a20, mut a21, mut a22, mut a23, mut a24] = a;
        for rc in RC {
            // theta
            let c0 = _mm512_ternarylogic_epi64::<0x96>(a00, a05, a10);
            let c0 = _mm512_ternarylogic_epi64::<0x96>(c0, a15, a20);
            let c1 = _mm512_ternarylogic_epi64::<0x96>(a01, a06, a11);
            let c1 = _mm512_ternarylogic_epi64::<0x96>(c1, a16, a21);
            let c2 = _mm512_ternarylogic_epi64::<0x96>(a02, a07, a12);
            let c2 = _mm512_ternarylogic_epi64::<0x96>(c2, a17, a22);
            let c3 = _mm512_ternarylogic_epi64::<0x96>(a03, a08, a13);
            let c3 = _mm512_ternarylogic_epi64::<0x96>(c3, a18, a23);
            let c4 = _mm512_ternarylogic_epi64::<0x96>(a04, a09, a14);
            let c4 = _mm512_ternarylogic_epi64::<0x96>(c4, a19, a24);
            let d0 = _mm512_xor_si512(c4, rol!(c1, 1));
            let d1 = _mm512_xor_si512(c0, rol!(c2, 1));
            let d2 = _mm512_xor_si512(c1, rol!(c3, 1));
            let d3 = _mm512_xor_si512(c2, rol!(c4, 1));
            let d4 = _mm512_xor_si512(c3, rol!(c0, 1));
            // theta apply + rho + pi: B[y][2x+3y] = rot(A[x][y]^D[x], r[x][y])
            let b00 = _mm512_xor_si512(a00, d0);
            let b01 = rol!(_mm512_xor_si512(a06, d1), 44);
            let b02 = rol!(_mm512_xor_si512(a12, d2), 43);
            let b03 = rol!(_mm512_xor_si512(a18, d3), 21);
            let b04 = rol!(_mm512_xor_si512(a24, d4), 14);
            let b05 = rol!(_mm512_xor_si512(a03, d3), 28);
            let b06 = rol!(_mm512_xor_si512(a09, d4), 20);
            let b07 = rol!(_mm512_xor_si512(a10, d0), 3);
            let b08 = rol!(_mm512_xor_si512(a16, d1), 45);
            let b09 = rol!(_mm512_xor_si512(a22, d2), 61);
            let b10 = rol!(_mm512_xor_si512(a01, d1), 1);
            let b11 = rol!(_mm512_xor_si512(a07, d2), 6);
            let b12 = rol!(_mm512_xor_si512(a13, d3), 25);
            let b13 = rol!(_mm512_xor_si512(a19, d4), 8);
            let b14 = rol!(_mm512_xor_si512(a20, d0), 18);
            let b15 = rol!(_mm512_xor_si512(a04, d4), 27);
            let b16 = rol!(_mm512_xor_si512(a05, d0), 36);
            let b17 = rol!(_mm512_xor_si512(a11, d1), 10);
            let b18 = rol!(_mm512_xor_si512(a17, d2), 15);
            let b19 = rol!(_mm512_xor_si512(a23, d3), 56);
            let b20 = rol!(_mm512_xor_si512(a02, d2), 62);
            let b21 = rol!(_mm512_xor_si512(a08, d3), 55);
            let b22 = rol!(_mm512_xor_si512(a14, d4), 39);
            let b23 = rol!(_mm512_xor_si512(a15, d0), 41);
            let b24 = rol!(_mm512_xor_si512(a21, d1), 2);
            // chi: a ^ (~b & c)  => ternlog 0xD2
            macro_rules! chi { ($x:expr,$y:expr,$z:expr) => { _mm512_ternarylogic_epi64::<0xD2>($x, $y, $z) } }
            a00 = chi!(b00, b01, b02); a01 = chi!(b01, b02, b03); a02 = chi!(b02, b03, b04); a03 = chi!(b03, b04, b00); a04 = chi!(b04, b00, b01);
            a05 = chi!(b05, b06, b07); a06 = chi!(b06, b07, b08); a07 = chi!(b07, b08, b09); a08 = chi!(b08, b09, b05); a09 = chi!(b09, b05, b06);
            a10 = chi!(b10, b11, b12); a11 = chi!(b11, b12, b13); a12 = chi!(b12, b13, b14); a13 = chi!(b13, b14, b10); a14 = chi!(b14, b10, b11);
            a15 = chi!(b15, b16, b17); a16 = chi!(b16, b17, b18); a17 = chi!(b17, b18, b19); a18 = chi!(b18, b19, b15); a19 = chi!(b19, b15, b16);
            a20 = chi!(b20, b21, b22); a21 = chi!(b21, b22, b23); a22 = chi!(b22, b23, b24); a23 = chi!(b23, b24, b20); a24 = chi!(b24, b20, b21);
            a00 = _mm512_xor_si512(a00, _mm512_set1_epi64(rc as i64));
        }
        let lanes = [a00, a01, a02, a03];
        let mut tmp = [[0u64; 8]; 4];
        for j in 0..4 { _mm512_storeu_si512(tmp[j].as_mut_ptr() as *mut _, lanes[j]); }
        for m in 0..8 {
            for j in 0..4 { out[m][8*j..8*j+8].copy_from_slice(&tmp[j][m].to_le_bytes()); }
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
            for simd in [false, simd_available()] {
                let mut out = [[0u8; 32]; 8];
                keccak256_x8(&msgs, &mut out, simd);
                for (m, o) in msgs.iter().zip(&out) {
                    let want: [u8; 32] = Keccak256::digest(m).into();
                    assert_eq!(*o, want, "round {round} simd={simd}");
                }
            }
        }
    }
}
