//! Hot-path bench: addresses per second, single thread, for the walk + Keccak paths that
//! main.rs uses. Requires AVX2, like genwallet itself.
//!
//! ```bash
//! cargo bench --bench hotpath
//! ```

use std::hint::black_box;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use k256::elliptic_curve::ff::PrimeField;
use k256::{AffinePoint, ProjectivePoint, Scalar};

#[path = "../src/keccak_x8.rs"]
#[allow(dead_code, unused_imports)] // its #[cfg(test)] module is inert under harness = false
mod keccak_x8;
#[path = "../src/ec_walk.rs"]
#[allow(unused_imports, dead_code)]
mod ec_walk;
#[path = "../src/glv.rs"]
#[allow(dead_code, unused_imports)] // its #[cfg(test)] module is inert under harness = false
mod glv;
#[cfg(ifma)]
#[path = "../src/ifma_walk.rs"]
#[allow(dead_code, unused_imports)] // its #[cfg(test)] module is inert under harness = false
mod ifma_walk;

const GLV_LAMBDA_BYTES: [u8; 32] = [
    0x53, 0x63, 0xad, 0x4c, 0xc0, 0x5c, 0x30, 0xe0, 0xa5, 0x26, 0x1c, 0x02, 0x88, 0x12, 0x64, 0x5a,
    0x12, 0x2e, 0x22, 0xea, 0x20, 0x81, 0x66, 0x78, 0xdf, 0x02, 0x96, 0x7c, 0x1b, 0x23, 0xbd, 0x72,
];
static GLV_LAMBDA: LazyLock<Scalar> = LazyLock::new(|| {
    Scalar::from_repr(GLV_LAMBDA_BYTES.into()).expect("lambda")
});

/// An 8-way Keccak-256 backend.
type Hash8 = fn(&[[u64; 8]; 8], &mut [[u8; 32]; 8]);

const WARMUP: Duration = Duration::from_secs(1);
const MEASURE: Duration = Duration::from_secs(3);
/// 4-nybble prefix "dead", as main.rs matches it.
const START_DEAD: [u8; 4] = [13, 14, 10, 13];
const FAST_DEAD: u8 = 0xde;

// --- mirrors of main.rs ------------------------------------------------------

#[inline(always)]
fn recover_match(base: &Scalar, offset: u64, which: u8) -> Scalar {
    let mut k = *base + Scalar::from(offset);
    k = match which >> 1 {
        0 => k,
        1 => k * *GLV_LAMBDA,
        _ => k * *GLV_LAMBDA * *GLV_LAMBDA,
    };
    if which & 1 != 0 {
        k = -k;
    }
    k
}

#[inline(always)]
fn match_nybbles(addr: &[u8], start: &[u8], end: &[u8], fast_fail: Option<u8>) -> bool {
    if let Some(expected) = fast_fail {
        if addr[0] != expected {
            return false;
        }
    }
    #[inline(always)]
    fn nybble(addr: &[u8], i: usize) -> u8 {
        if i % 2 == 0 {
            addr[i / 2] >> 4
        } else {
            addr[i / 2] & 0x0F
        }
    }
    for (i, &expected) in start.iter().enumerate() {
        if nybble(addr, i) != expected {
            return false;
        }
    }
    if !end.is_empty() {
        let suffix_start = 40 - end.len();
        for (i, &expected) in end.iter().enumerate() {
            if nybble(addr, suffix_start + i) != expected {
                return false;
            }
        }
    }
    true
}

/// Mirrors main.rs without `cfg(ifma)`: affine ±jG walk with one batched inversion, GLV
/// candidates written straight into Keccak lanes, 8-way keccak.
fn run_walk(hash: Hash8) -> (u64, f64) {
    let mut start = ProjectivePoint::GENERATOR;
    for _ in 0..97 {
        start += AffinePoint::GENERATOR;
    }
    let mut walker = ec_walk::Walker::new(&start);
    let mut affines = ec_walk::Walker::new_batch_buffer();
    let beta = *glv::BETA;
    let base = Scalar::from(0x1234_5678u64);
    let mut lanes = [[[0u64; 8]; 8]; glv::BATCHES_PER_FILL];
    let mut hashes = [[0u8; 32]; 8];
    let end_empty: [u8; 0] = [];

    let step = || -> u64 {
        walker.next_batch(&mut affines);
        let mut addrs = 0u64;
        for (group, points) in affines.chunks_exact(glv::POINTS_PER_FILL).enumerate() {
            glv::fill_lanes(points, &beta, &mut lanes);
            for (b, batch_lanes) in lanes.iter().enumerate() {
                hash(batch_lanes, &mut hashes);
                for (m, hash) in hashes.iter().enumerate() {
                    if match_nybbles(&hash[12..], &START_DEAD, &end_empty, Some(FAST_DEAD)) {
                        let c = b * 8 + m;
                        let i = group * glv::POINTS_PER_FILL + c / glv::PER_POINT;
                        black_box(recover_match(&base, i as u64, (c % glv::PER_POINT) as u8));
                    }
                    addrs += 1;
                }
            }
        }
        addrs
    };

    measure(step)
}

/// Mirrors main.rs with `cfg(ifma)`: 8 walks in IFMA lanes, 6 keccak calls per point.
#[cfg(ifma)]
fn run_ifma() -> (u64, f64) {
    let bases: [Scalar; ifma_walk::LANES] = core::array::from_fn(|l| Scalar::from(0x1234_5678u64 + 97 * l as u64));
    let mut walker = ifma_walk::Walker8::new(&bases.map(|k| ProjectivePoint::GENERATOR * k));
    let end_empty: [u8; 0] = [];
    measure(|| {
        walker.next_hashes(|lane, i, which, hash| {
            if match_nybbles(&hash[12..], &START_DEAD, &end_empty, Some(FAST_DEAD)) {
                black_box(recover_match(&bases[lane], i as u64, which));
            }
            false
        });
        (ec_walk::BATCH * ifma_walk::LANES * glv::PER_POINT) as u64
    })
}

/// Warms `step` up for `WARMUP`, then runs it for `MEASURE`: (addresses, addresses/s).
fn measure(mut step: impl FnMut() -> u64) -> (u64, f64) {
    let warm_deadline = Instant::now() + WARMUP;
    while Instant::now() < warm_deadline {
        step();
    }
    let mut total = 0u64;
    let start = Instant::now();
    let deadline = start + MEASURE;
    while Instant::now() < deadline {
        total += step();
    }
    (total, total as f64 / start.elapsed().as_secs_f64())
}

fn row(label: &str, addrs: u64, rate: f64, baseline: f64) {
    let mult = rate / baseline;
    println!(
        "{:<36} {:>12}  {:>12.0}  {:>6.2}×",
        label, addrs, rate, mult
    );
}

fn main() {
    println!("genwallet hot-path bench (GLV×6, single thread, warmup={WARMUP:?} measure={MEASURE:?})");
    println!();
    println!("{:<36} {:>12}  {:>12}  {:>7}", "variant", "addrs", "addr/s", "vs avx2");
    println!("{}", "-".repeat(78));

    let (a0, r0) = run_walk(keccak_x8::keccak256_x8_avx2);
    row("affine walk + x8 avx2", a0, r0, r0);
    #[cfg(target_feature = "avx512f")]
    {
        let (a, r) = run_walk(keccak_x8::keccak256_x8);
        row("affine walk + x8 avx512", a, r, r0);
    }
    #[cfg(ifma)]
    {
        let (a, r) = run_ifma();
        row("ifma walk ×8 + x8 avx512", a, r, r0);
    }
}
