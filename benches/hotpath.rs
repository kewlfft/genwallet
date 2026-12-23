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

const WARMUP: Duration = Duration::from_millis(200);
/// The fastest of `ROUNDS` slices counts: interruptions and clock dips only slow one down.
const SLICE: Duration = Duration::from_millis(200);
const ROUNDS: usize = 5;

fn bases<W: GlvWalk>() -> Vec<Scalar> {
    (0..W::LANES as u64).map(|l| Scalar::from(0x1234_5678 + 97 * l)).collect()
}

fn walk<W: GlvWalk>() -> W {
    W::new(&bases::<W>().iter().map(|k| ProjectivePoint::GENERATOR * k).collect::<Vec<_>>())
}

/// Addresses/s of a search for "dead", as main.rs does it.
fn run<W: GlvWalk>(mut walk: W) -> f64 {
    let bases = bases::<W>();
    let pattern = pattern::Pattern::new("dead", "", false).unwrap();
    let filter = pattern.filter();
    measure(|| {
        walk.next_hashes(&filter, |lane, i, which, hash| {
            if pattern.matches(hash[12..].try_into().unwrap()) {
                black_box(glv::recover_scalar(&bases[lane], i as u64, which));
            }
            false
        });
        W::ADDRS
    })
}

/// Addresses/s of `step`, which returns how many it hashed.
fn measure(mut step: impl FnMut() -> u64) -> f64 {
    let mut slice = |length| {
        let (start, mut total) = (Instant::now(), 0);
        while start.elapsed() < length {
            total += step();
        }
        total as f64 / start.elapsed().as_secs_f64()
    };
    slice(WARMUP);
    (0..ROUNDS).map(|_| slice(SLICE)).fold(0.0, f64::max)
}

fn main() {
    let mut avx2: ScalarWalk = walk();
    avx2.hash = keccak_x8::keccak256_x8_avx2;
    let mut rows = vec![("affine walk + x8 avx2", run(avx2))];
    #[cfg(target_feature = "avx512f")]
    rows.push(("affine walk + x8 avx512", run(walk::<ScalarWalk>())));
    #[cfg(ifma)]
    rows.push(("ifma walk ×8 + x8 avx512", run(walk::<ifma_walk::Walker8>())));

    println!("genwallet hot path (GLV×6, single thread, best of {ROUNDS} × {SLICE:?})\n");
    println!("{:<28} {:>12}  {:>7}", "variant", "addr/s", "vs avx2");
    for (label, rate) in &rows {
        println!("{label:<28} {rate:>12.0}  {:>6.2}×", rate / rows[0].1);
    }
}
