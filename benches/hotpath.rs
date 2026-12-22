//! Hot-path bench: addresses per second, single thread, for the walk + Keccak paths that
//! main.rs uses. Requires AVX2, like genwallet itself.
//!
//! ```bash
//! cargo bench --bench hotpath
//! ```

use std::hint::black_box;
use std::time::{Duration, Instant};

use k256::{ProjectivePoint, Scalar};

// Their #[cfg(test)] modules are inert under harness = false.
#[path = "../src/ec_walk.rs"]
#[allow(dead_code, unused_imports)]
mod ec_walk;
#[path = "../src/glv.rs"]
#[allow(dead_code, unused_imports)]
mod glv;
#[cfg(ifma)]
#[path = "../src/ifma_walk.rs"]
#[allow(dead_code, unused_imports)]
mod ifma_walk;
#[path = "../src/keccak_x8.rs"]
#[allow(dead_code, unused_imports)]
mod keccak_x8;
#[path = "../src/pattern.rs"]
#[allow(dead_code, unused_imports)]
mod pattern;

use glv::{GlvWalk, ScalarWalk};

const WARMUP: Duration = Duration::from_secs(1);
const MEASURE: Duration = Duration::from_secs(3);

fn bases<W: GlvWalk>() -> Vec<Scalar> {
    (0..W::LANES as u64).map(|l| Scalar::from(0x1234_5678 + 97 * l)).collect()
}

fn walk<W: GlvWalk>() -> W {
    W::new(&bases::<W>().iter().map(|k| ProjectivePoint::GENERATOR * k).collect::<Vec<_>>())
}

/// (addresses, addresses/s) of a search for "dead", as main.rs does it.
fn run<W: GlvWalk>(mut walk: W) -> (u64, f64) {
    let bases = bases::<W>();
    let pattern = pattern::Pattern::new("dead", "").unwrap();
    measure(|| {
        walk.next_hashes(|lane, i, which, hash| {
            if pattern.matches(hash[12..].try_into().unwrap()) {
                black_box(glv::recover_scalar(&bases[lane], i as u64, which));
            }
            false
        });
        W::ADDRS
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

    let mut avx2: ScalarWalk = walk();
    avx2.hash = keccak_x8::keccak256_x8_avx2;
    let (a0, r0) = run(avx2);
    row("affine walk + x8 avx2", a0, r0, r0);
    #[cfg(target_feature = "avx512f")]
    {
        let (a, r) = run(walk::<ScalarWalk>());
        row("affine walk + x8 avx512", a, r, r0);
    }
    #[cfg(ifma)]
    {
        let (a, r) = run(walk::<ifma_walk::Walker8>());
        row("ifma walk ×8 + x8 avx512", a, r, r0);
    }
}
