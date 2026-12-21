//! Sets `cfg(ifma)` when the target has AVX-512 IFMA + BW (e.g. `target-cpu=native` on
//! Ice Lake, Tiger Lake, Sapphire Rapids, Zen 4 or newer), selecting the 8-lane walk.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(ifma)");
    let features = std::env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    let has = |f: &str| features.split(',').any(|x| x == f);
    if has("avx512ifma") && has("avx512bw") {
        println!("cargo::rustc-cfg=ifma");
    }
}
