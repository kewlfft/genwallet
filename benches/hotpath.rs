//! Hot-path microbench (GLV ×6 loop). Does not modify the CLI.
//!
//! ```bash
//! cargo bench --bench hotpath
//! ```

use std::hint::black_box;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::hazmat::FieldArithmetic;
use k256::elliptic_curve::point::{AffineCoordinates, BatchNormalize};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, Secp256k1};
use keccak_asm::{Digest, Keccak256};

#[path = "../src/keccak_x8.rs"]
#[allow(unused_imports)] // its #[cfg(test)] module is inert under harness = false
mod keccak_x8;
#[path = "../src/ec_walk.rs"]
#[allow(unused_imports, dead_code)]
mod ec_walk;
#[path = "../src/glv.rs"]
#[allow(dead_code)]
mod glv;
#[cfg(ifma)]
#[path = "../src/ifma_walk.rs"]
#[allow(dead_code, unused_imports)] // its #[cfg(test)] module is inert under harness = false
mod ifma_walk;

type FieldElement = <Secp256k1 as FieldArithmetic>::FieldElement;

const GLV_BETA_BYTES: [u8; 32] = [
    0x7a, 0xe9, 0x6a, 0x2b, 0x65, 0x7c, 0x07, 0x10, 0x6e, 0x64, 0x47, 0x9e, 0xac, 0x34, 0x34, 0xe9,
    0x9c, 0xf0, 0x49, 0x75, 0x12, 0xf5, 0x89, 0x95, 0xc1, 0x39, 0x6c, 0x28, 0x71, 0x95, 0x01, 0xee,
];
const GLV_LAMBDA_BYTES: [u8; 32] = [
    0x53, 0x63, 0xad, 0x4c, 0xc0, 0x5c, 0x30, 0xe0, 0xa5, 0x26, 0x1c, 0x02, 0x88, 0x12, 0x64, 0x5a,
    0x12, 0x2e, 0x22, 0xea, 0x20, 0x81, 0x66, 0x78, 0xdf, 0x02, 0x96, 0x7c, 0x1b, 0x23, 0xbd, 0x72,
];

static GLV_BETA: LazyLock<FieldElement> = LazyLock::new(|| {
    FieldElement::from_repr(GLV_BETA_BYTES.into()).expect("beta")
});
static GLV_BETA2: LazyLock<FieldElement> = LazyLock::new(|| *GLV_BETA * *GLV_BETA);
static GLV_LAMBDA: LazyLock<Scalar> = LazyLock::new(|| {
    Scalar::from_repr(GLV_LAMBDA_BYTES.into()).expect("lambda")
});

const WARMUP: Duration = Duration::from_secs(1);
const MEASURE: Duration = Duration::from_secs(3);
const GLV_PER_POINT: u64 = 6;

// --- shared GLV helpers (mirror main.rs) ------------------------------------

#[inline(always)]
fn glv_coords_current(point: &AffinePoint, beta: &FieldElement) -> [(FieldBytes, FieldBytes, u8); 6] {
    let x = point.x();
    let y = point.y();
    let y_fe = FieldElement::from_repr(y).expect("y");
    let y_neg = (-y_fe).to_repr();
    let x_fe = FieldElement::from_repr(x).expect("x");
    let x_phi = x_fe * beta;
    let x_phi2 = (x_phi * beta).to_repr();
    let x_phi = x_phi.to_repr();
    [
        (x, y, 0),
        (x, y_neg, 1),
        (x_phi, y, 2),
        (x_phi, y_neg, 3),
        (x_phi2, y, 4),
        (x_phi2, y_neg, 5),
    ]
}

#[inline(always)]
fn glv_coords_beta2(point: &AffinePoint, beta: &FieldElement, beta2: &FieldElement) -> [(FieldBytes, FieldBytes, u8); 6] {
    let x = point.x();
    let y = point.y();
    let y_fe = FieldElement::from_repr(y).expect("y");
    let y_neg = (-y_fe).to_repr();
    let x_fe = FieldElement::from_repr(x).expect("x");
    let x_phi = (x_fe * beta).to_repr();
    let x_phi2 = (x_fe * beta2).to_repr();
    [
        (x, y, 0),
        (x, y_neg, 1),
        (x_phi, y, 2),
        (x_phi, y_neg, 3),
        (x_phi2, y, 4),
        (x_phi2, y_neg, 5),
    ]
}

#[inline(always)]
fn recover_loop(base: &Scalar, offset: u64, which: u8) -> Scalar {
    let mut k = *base + Scalar::from(offset);
    for _ in 0..(which >> 1) {
        k *= *GLV_LAMBDA;
    }
    if which & 1 != 0 {
        k = -k;
    }
    k
}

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

const START_DEAD: [u8; 4] = [13, 14, 10, 13];
const FAST_DEAD: u8 = 0xde;

#[inline(always)]
fn match_packed_dead(addr: &[u8]) -> bool {
    if addr[0] != FAST_DEAD {
        return false;
    }
    let n0 = addr[0] >> 4;
    let n1 = addr[0] & 0x0f;
    let n2 = addr[1] >> 4;
    let n3 = addr[1] & 0x0f;
    n0 == 13 && n1 == 14 && n2 == 10 && n3 == 13
}

// --- Keccak backends --------------------------------------------------------

trait KeccakFn {
    fn hash_xy(x: &FieldBytes, y: &FieldBytes) -> [u8; 32];
}

struct AsmKeccak;
impl KeccakFn for AsmKeccak {
    #[inline(always)]
    fn hash_xy(x: &FieldBytes, y: &FieldBytes) -> [u8; 32] {
        let mut h = Keccak256::new();
        h.update(x);
        h.update(y);
        h.finalize().into()
    }
}

/// Mirrors main.rs: one hasher reused via finalize_reset (stored in thread-local).
struct AsmReset;
impl KeccakFn for AsmReset {
    #[inline(always)]
    fn hash_xy(x: &FieldBytes, y: &FieldBytes) -> [u8; 32] {
        KECCAK_HASHER.with(|cell| {
            let mut h = cell.borrow_mut();
            h.update(x);
            h.update(y);
            h.finalize_reset().into()
        })
    }
}

std::thread_local! {
    static KECCAK_HASHER: std::cell::RefCell<Keccak256> =
        std::cell::RefCell::new(Keccak256::new());
}

enum GlvCoords {
    Current,
    Beta2,
}

enum Matcher {
    None,
    NybblesDead,
    PackedDead,
}

enum RecoverOnMatch {
    Off,
    Loop,
    Match,
}

fn run<K: KeccakFn>(
    batch_size: usize,
    coords: GlvCoords,
    matcher: Matcher,
    recover: RecoverOnMatch,
) -> (u64, f64) {
    let mut current = ProjectivePoint::GENERATOR;
    for _ in 0..97 {
        current += AffinePoint::GENERATOR;
    }
    let g = AffinePoint::GENERATOR;
    let beta = *GLV_BETA;
    let beta2 = *GLV_BETA2;
    let base = Scalar::from(0x1234_5678u64);
    let mut batch = vec![ProjectivePoint::IDENTITY; batch_size];
    let start_dead = START_DEAD;
    let end_empty: [u8; 0] = [];

    let mut step = |current: &mut ProjectivePoint| -> u64 {
        let mut p = *current;
        for slot in &mut batch {
            *slot = p;
            p += g;
        }
        let affines = <ProjectivePoint as BatchNormalize<_>>::batch_normalize_vartime(batch.as_slice());
        let mut addrs = 0u64;
        for (i, point) in affines.iter().enumerate() {
            let coords6 = match coords {
                GlvCoords::Current => glv_coords_current(point, &beta),
                GlvCoords::Beta2 => glv_coords_beta2(point, &beta, &beta2),
            };
            for (x, y, which) in coords6 {
                let hash = K::hash_xy(&x, &y);
                let addr = &hash[12..];
                let matched = match matcher {
                    Matcher::None => black_box(addr[0]) != 255,
                    Matcher::NybblesDead => {
                        match_nybbles(addr, &start_dead, &end_empty, Some(FAST_DEAD))
                    }
                    Matcher::PackedDead => match_packed_dead(addr),
                };
                if matched {
                    match recover {
                        RecoverOnMatch::Off => {}
                        RecoverOnMatch::Loop => {
                            black_box(recover_loop(&base, i as u64, which));
                        }
                        RecoverOnMatch::Match => {
                            black_box(recover_match(&base, i as u64, which));
                        }
                    }
                }
                addrs += 1;
            }
        }
        *current = p;
        addrs
    };

    let warm_deadline = Instant::now() + WARMUP;
    while Instant::now() < warm_deadline {
        step(&mut current);
    }

    let mut total = 0u64;
    let start = Instant::now();
    let deadline = start + MEASURE;
    while Instant::now() < deadline {
        total += step(&mut current);
    }
    (total, total as f64 / start.elapsed().as_secs_f64())
}

/// Mirrors main.rs: GLV×6 candidates hashed 8 at a time, nybble matcher on each digest.
fn run_x8(batch_size: usize, simd: bool) -> (u64, f64) {
    assert!(batch_size * GLV_PER_POINT as usize % 8 == 0);
    let mut current = ProjectivePoint::GENERATOR;
    for _ in 0..97 {
        current += AffinePoint::GENERATOR;
    }
    let g = AffinePoint::GENERATOR;
    let beta = *GLV_BETA;
    let base = Scalar::from(0x1234_5678u64);
    let mut batch = vec![ProjectivePoint::IDENTITY; batch_size];
    let mut msgs = [[0u8; 64]; 8];
    let mut tags = [(0usize, 0u8); 8];
    let mut hashes = [[0u8; 32]; 8];
    let end_empty: [u8; 0] = [];

    let mut step = |current: &mut ProjectivePoint| -> u64 {
        let mut p = *current;
        for slot in &mut batch {
            *slot = p;
            p += g;
        }
        let affines = <ProjectivePoint as BatchNormalize<_>>::batch_normalize_vartime(batch.as_slice());
        let mut candidates = affines.iter().enumerate().flat_map(|(i, point)| {
            glv_coords_current(point, &beta).map(|(x, y, which)| (i, x, y, which))
        });
        let mut addrs = 0u64;
        for _ in 0..batch_size * GLV_PER_POINT as usize / 8 {
            for (msg, tag) in msgs.iter_mut().zip(&mut tags) {
                let (i, x, y, which) = candidates.next().unwrap();
                msg[..32].copy_from_slice(&x);
                msg[32..].copy_from_slice(&y);
                *tag = (i, which);
            }
            keccak_x8::keccak256_x8(&keccak_x8::lanes_from_msgs(&msgs), &mut hashes, simd);
            for (hash, &(i, which)) in hashes.iter().zip(&tags) {
                if match_nybbles(&hash[12..], &START_DEAD, &end_empty, Some(FAST_DEAD)) {
                    black_box(recover_match(&base, i as u64, which));
                }
                addrs += 1;
            }
        }
        *current = p;
        addrs
    };

    let warm_deadline = Instant::now() + WARMUP;
    while Instant::now() < warm_deadline {
        step(&mut current);
    }
    let mut total = 0u64;
    let start = Instant::now();
    let deadline = start + MEASURE;
    while Instant::now() < deadline {
        total += step(&mut current);
    }
    (total, total as f64 / start.elapsed().as_secs_f64())
}

/// Mirrors main.rs: affine ±jG walk with one batched inversion, GLV candidates written
/// straight into Keccak lanes, 8-way keccak.
fn run_walk(simd: bool) -> (u64, f64) {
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

    let mut step = || -> u64 {
        walker.next_batch(&mut affines);
        let mut addrs = 0u64;
        for (group, points) in affines.chunks_exact(glv::POINTS_PER_FILL).enumerate() {
            glv::fill_lanes(points, &beta, &mut lanes);
            for (b, batch_lanes) in lanes.iter().enumerate() {
                keccak_x8::keccak256_x8(batch_lanes, &mut hashes, simd);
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

/// Mirrors main.rs with `cfg(ifma)`: 8 walks in IFMA lanes, 6 keccak calls per point.
#[cfg(ifma)]
fn run_ifma() -> (u64, f64) {
    let bases: [Scalar; ifma_walk::LANES] = core::array::from_fn(|l| Scalar::from(0x1234_5678u64 + 97 * l as u64));
    let mut walker = ifma_walk::Walker8::new(&bases.map(|k| ProjectivePoint::GENERATOR * k));
    let beta8 = ifma_walk::Fe::splat(&ifma_walk::limbs52(&ifma_walk::words_of(&glv::BETA)));
    let mut hashes = [[[0u8; 32]; 8]; 6];
    let end_empty: [u8; 0] = [];

    let mut step = || -> u64 {
        walker.next_batch(|i, x, y| {
            ifma_walk::glv_hashes(x, y, &beta8, &mut hashes);
            for (which, lane_hashes) in hashes.iter().enumerate() {
                for (lane, hash) in lane_hashes.iter().enumerate() {
                    if match_nybbles(&hash[12..], &START_DEAD, &end_empty, Some(FAST_DEAD)) {
                        black_box(recover_match(&bases[lane], i as u64, which as u8));
                    }
                }
            }
        });
        (ifma_walk::BATCH * ifma_walk::LANES) as u64 * GLV_PER_POINT
    };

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
    println!("genwallet hot-path bench (GLV×6, release profile)");
    println!("warmup={WARMUP:?}  measure={MEASURE:?}");
    println!();
    println!(
        "{:<36} {:>12}  {:>12}  {:>7}",
        "variant", "addrs", "addr/s", "vs base"
    );
    println!("{}", "-".repeat(78));

    let g = AffinePoint::GENERATOR;
    let c = glv_coords_current(&g, &GLV_BETA);
    let (x, y, _) = c[0];
    let a = AsmReset::hash_xy(&x, &y);
    let c2 = AsmKeccak::hash_xy(&x, &y);
    assert_eq!(a, c2);
    {
        let mut reset = Keccak256::new();
        for i in 0..10_000u64 {
            reset.update(x);
            reset.update(y);
            reset.update(i.to_be_bytes());
            let r1: [u8; 32] = reset.finalize_reset().into();
            let mut fresh = Keccak256::new();
            fresh.update(x);
            fresh.update(y);
            fresh.update(i.to_be_bytes());
            let r2: [u8; 32] = fresh.finalize().into();
            assert_eq!(r1, r2, "reset mismatch at {i}");
        }
    }
    println!("correctness: keccak-asm reset vs fresh (10k hashes) ✓");
    println!();

    let (a0, r0) = run::<AsmReset>(2048, GlvCoords::Current, Matcher::None, RecoverOnMatch::Off);
    row("baseline batch=2048 asm-reset", a0, r0, r0);

    println!();
    println!("-- 8-way keccak, main.rs loop (batch=2048, 4-nybble prefix) --");
    let (am, rm) = run::<AsmReset>(2048, GlvCoords::Current, Matcher::NybblesDead, RecoverOnMatch::Match);
    row("old main.rs loop (asm-reset)", am, rm, r0);
    if keccak_x8::simd_available() {
        let (ax, rx) = run_x8(2048, true);
        row("x8 avx512", ax, rx, r0);
    } else {
        println!("x8 avx512: not available on this CPU");
    }
    let (af, rf) = run_x8(2048, false);
    row("x8 fallback (keccak-asm)", af, rf, r0);
    if keccak_x8::simd_available() {
        let (aw, rw) = run_walk(true);
        row("affine walk + x8 avx512", aw, rw, r0);
    }
    let (awf, rwf) = run_walk(false);
    row("affine walk + keccak-asm", awf, rwf, r0);
    #[cfg(ifma)]
    {
        let (ai, ri) = run_ifma();
        row("ifma walk ×8 + x8 avx512", ai, ri, r0);
    }

    println!();
    println!("-- batch size (asm-reset) --");
    for bs in [512usize, 1024, 2048, 4096, 8192] {
        let (a, r) = run::<AsmReset>(bs, GlvCoords::Current, Matcher::None, RecoverOnMatch::Off);
        row(&format!("batch={bs}"), a, r, r0);
    }

    println!();
    println!("-- keccak backend (batch=2048) --");
    let (a_s, r_s) = run::<AsmKeccak>(2048, GlvCoords::Current, Matcher::None, RecoverOnMatch::Off);
    row("asm new-hasher", a_s, r_s, r0);

    println!();
    println!("-- GLV coords (batch=2048) --");
    let (a3, r3) = run::<AsmReset>(2048, GlvCoords::Beta2, Matcher::None, RecoverOnMatch::Off);
    row("precomputed β²", a3, r3, r0);

    println!();
    println!("-- matcher (batch=2048, 4-nybble prefix) --");
    let (a4, r4) = run::<AsmReset>(2048, GlvCoords::Current, Matcher::NybblesDead, RecoverOnMatch::Off);
    row("nybble matcher", a4, r4, r0);
    let (a5, r5) = run::<AsmReset>(2048, GlvCoords::Current, Matcher::PackedDead, RecoverOnMatch::Off);
    row("packed matcher", a5, r5, r0);

    println!();
    println!("-- recover on rare match (batch=2048) --");
    let (a6, r6) = run::<AsmReset>(2048, GlvCoords::Current, Matcher::None, RecoverOnMatch::Loop);
    row("recover loop (never hits)", a6, r6, r0);
    let (a7, r7) = run::<AsmReset>(2048, GlvCoords::Current, Matcher::None, RecoverOnMatch::Match);
    row("recover match (never hits)", a7, r7, r0);
}
