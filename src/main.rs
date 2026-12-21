#[cfg(not(target_arch = "x86_64"))]
compile_error!("genwallet requires x86_64 (keccak-asm)");

#[cfg(feature = "mnemonic")]
use bip32::XPrv;
#[cfg(feature = "mnemonic")]
use bip39::Mnemonic;
use k256::{NonZeroScalar, ProjectivePoint, Scalar, SecretKey};
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::point::AffineCoordinates;

use rand::distr::{Alphanumeric, SampleString};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use scrypt::{scrypt, Params as ScryptParams};
use aes::Aes128;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};

use std::sync::atomic::{AtomicUsize, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use clap::Parser;
use core::fmt::NumBuffer;
use std::fs;
use std::path::{Path, PathBuf};
use rpassword::prompt_password;
use std::thread;
use keccak_asm::{Digest, Keccak256};
use indicatif::{ProgressBar, ProgressStyle};

// `ifma` (set by build.rs): the target has AVX-512 IFMA + BW, so the walk runs 8 lanes on
// `ifma_walk`; otherwise one scalar walk on `ec_walk` + `glv`.
#[cfg_attr(ifma, allow(dead_code))]
mod ec_walk;
#[cfg_attr(ifma, allow(dead_code))]
mod glv;
#[cfg(ifma)]
mod ifma_walk;
mod keccak_x8;
#[cfg(not(ifma))]
use ec_walk::Walker;
#[cfg(not(ifma))]
use glv::{BATCHES_PER_FILL, POINTS_PER_FILL, fill_lanes};
#[cfg(not(ifma))]
use keccak_x8::keccak256_x8;

/// BIP44 Ethereum account 0: `m/44'/60'/0'/0/0`.
#[cfg(feature = "mnemonic")]
static ETH_DERIVATION_PATH: LazyLock<bip32::DerivationPath> = LazyLock::new(|| {
    "m/44'/60'/0'/0/0"
        .parse()
        .expect("static BIP44 Ethereum path")
});

/// secp256k1 GLV eigenvalue λ: φ(P) = λ·P = (β·x, y).
/// Each walked point yields 6 address candidates: ±P, ±φ(P), ±φ²(P).
const GLV_PER_POINT: u64 = glv::PER_POINT as u64;


/// Big-endian λ bytes (cube root of unity in the scalar field).
const GLV_LAMBDA_BYTES: [u8; 32] = [
    0x53, 0x63, 0xad, 0x4c, 0xc0, 0x5c, 0x30, 0xe0, 0xa5, 0x26, 0x1c, 0x02, 0x88, 0x12, 0x64, 0x5a,
    0x12, 0x2e, 0x22, 0xea, 0x20, 0x81, 0x66, 0x78, 0xdf, 0x02, 0x96, 0x7c, 0x1b, 0x23, 0xbd, 0x72,
];

static GLV_LAMBDA: LazyLock<Scalar> = LazyLock::new(|| {
    Scalar::from_repr(GLV_LAMBDA_BYTES.into()).expect("GLV lambda is a valid scalar")
});

/// Recover `± λ^power · (base + offset)` from a GLV match.
/// `which`: bit0 = negate, bits1.. = endomorphism power (0/1/2).
#[inline(always)]
fn recover_glv_scalar(base: &Scalar, offset: u64, which: u8) -> Scalar {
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
fn address_from_keccak(hash: impl AsRef<[u8]>) -> [u8; 20] {
    hash.as_ref()[12..32]
        .try_into()
        .expect("keccak digest is 32 bytes")
}

struct SimpleWallet {
    private_key: SecretKey,
    address: [u8; 20],
}

impl SimpleWallet {
    fn new(private_key: SecretKey) -> Self {
        let public_key = private_key.public_key();
        let point = public_key.as_affine();
        let mut hasher = Keccak256::new();
        hasher.update(point.x());
        hasher.update(point.y());
        let hash = hasher.finalize();
        Self {
            private_key,
            address: address_from_keccak(hash),
        }
    }

    #[cfg(feature = "mnemonic")]
    fn from_mnemonic(mnemonic: &Mnemonic) -> Result<Self, Box<dyn std::error::Error>> {
        let seed = mnemonic.to_seed("");
        let xprv = XPrv::derive_from_path(&seed, &ETH_DERIVATION_PATH)?;
        Ok(Self::new(SecretKey::from(xprv.private_key())))
    }

    fn to_bytes(&self) -> [u8; 32] {
        self.private_key.to_bytes().into()
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "genwallet",
    author = "Wallet Generator",
    version,
    about = "Generate Ethereum wallets with address pattern matching",
)]
struct Args {
    #[arg(short = 's', long = "start", default_value = "")]
    start_pattern: String,

    #[arg(short = 'e', long = "end", default_value = "")]
    end_pattern: String,

    /// Print the full private key (default: redacted)
    #[arg(long = "show-key")]
    show_key: bool,

    #[arg(short = 'p', long = "password")]
    password: Option<String>,

    #[arg(long = "ask-password")]
    ask_password: bool,

    #[arg(short = 'o', long = "output-dir")]
    output_dir: Option<String>,

    #[arg(short = 'n', long = "wallets", default_value = "1")]
    count: usize,

    #[arg(short = 't', long = "threads")]
    threads: Option<usize>,

    /// Search via BIP39 mnemonics (requires `--features mnemonic`)
    #[cfg(feature = "mnemonic")]
    #[arg(long = "show-mnemonic")]
    show_mnemonic: bool,
}

fn redact_private_key(private_key: &str) -> String {
    format!("{}...{}", &private_key[..4], &private_key[private_key.len() - 4..])
}

fn save_encrypted_wallet(
    wallet: &SimpleWallet,
    password: &str,
    output_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let addr = hex::encode(wallet.address);
    let file_path = output_dir.join(format!("{addr}.json"));
    let private_key_bytes = wallet.to_bytes();

    let mut rng = rand::rng();
    let mut salt = [0u8; 32];
    let mut iv = [0u8; 16];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut iv);

    // ethers.js-compatible scrypt: n=2^18=262144, r=8, p=1
    let mut derived_key = [0u8; 32];
    let scrypt_params = ScryptParams::new(18, 8, 1).unwrap();
    scrypt(password.as_bytes(), &salt, &scrypt_params, &mut derived_key).unwrap();

    let ciphertext = encrypt_private_key(&derived_key[..16], &iv, private_key_bytes);

    let mut mac_hasher = Keccak256::new();
    mac_hasher.update(&derived_key[16..32]);
    mac_hasher.update(&ciphertext);
    let mac = mac_hasher.finalize();

    let id = keystore_id(&mut rng);

    let keystore = serde_json::json!({
        "version": 3,
        "id": id,
        "address": format!("0x{addr}"),
        "crypto": {
            "ciphertext": hex::encode(ciphertext),
            "cipherparams": { "iv": hex::encode(iv) },
            "cipher": "aes-128-ctr",
            "kdf": "scrypt",
            "kdfparams": {
                "dklen": 32,
                "salt": hex::encode(salt),
                "n": 262144,
                "r": 8,
                "p": 1,
            },
            "mac": hex::encode(mac),
        },
    });

    fs::write(&file_path, serde_json::to_string_pretty(&keystore)?)?;
    Ok(file_path)
}

/// AES-128-CTR as Web3 keystores define it: the whole 16-byte IV is the big-endian counter.
fn encrypt_private_key(key: &[u8], iv: &[u8; 16], private_key: [u8; 32]) -> [u8; 32] {
    let mut cipher = Ctr128BE::<Aes128>::new_from_slices(key, iv).unwrap();
    let mut ciphertext = private_key;
    cipher.apply_keystream(&mut ciphertext);
    ciphertext
}

/// Random (v4) UUID: geth and foundry refuse a keystore whose `id` is not one.
fn keystore_id(rng: &mut impl Rng) -> String {
    let mut b = [0u8; 16];
    rng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// Claim a result slot, encrypt/save, and report. Returns `true` when this worker should stop.
/// A wallet that cannot be saved is printed in full to stderr so it is not lost.
fn claim_and_save(
    wallet: &SimpleWallet,
    password: &str,
    output_dir: &Path,
    pb: &ProgressBar,
    found_count: &AtomicUsize,
    saved_count: &AtomicUsize,
    args_count: usize,
    show_key: bool,
    #[cfg(feature = "mnemonic")] mnemonic: Option<&Mnemonic>,
) -> bool {
    let idx = found_count.fetch_add(1, Ordering::AcqRel);
    if idx >= args_count {
        return true;
    }
    let done = idx + 1 >= args_count;

    match save_encrypted_wallet(wallet, password, output_dir) {
        Ok(path) => {
            pb.suspend(|| {
                println!("\n🎉 Found wallet {} of {}", idx + 1, args_count);
                println!("Address:    0x{}", hex::encode(wallet.address));
                let pk = hex::encode(wallet.to_bytes());
                if show_key {
                    println!("PrivateKey: {pk}");
                } else {
                    println!("PrivateKey: {}", redact_private_key(&pk));
                }
                #[cfg(feature = "mnemonic")]
                if let Some(m) = mnemonic {
                    println!("Mnemonic:   {m}");
                }
                println!("Saved to:   {}", path.display());
                println!("---");
            });
            saved_count.fetch_add(1, Ordering::Relaxed);
            done
        }
        Err(e) => {
            pb.suspend(|| {
                eprintln!("\nError: could not save wallet {}: {e}", idx + 1);
                eprintln!("Address:    0x{}", hex::encode(wallet.address));
                eprintln!("PrivateKey: {}", hex::encode(wallet.to_bytes()));
                #[cfg(feature = "mnemonic")]
                if let Some(m) = mnemonic {
                    eprintln!("Mnemonic:   {m}");
                }
            });
            done
        }
    }
}

/// Uniform key in (0, n): rejection resamples (~2^-128 odds), never a fixed fallback key.
fn random_scalar(rng: &mut impl Rng) -> Scalar {
    loop {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        if let Ok(sk) = SecretKey::from_slice(&bytes) {
            return *sk.to_nonzero_scalar().as_ref();
        }
    }
}

fn hex_to_nybbles(hex_str: &str) -> Result<Vec<u8>, String> {
    hex_str
        .chars()
        .map(|c| {
            c.to_digit(16)
                .map(|d| d as u8)
                .ok_or_else(|| format!("Pattern '{hex_str}' must be hex digits only (no 0x)"))
        })
        .collect()
}

#[inline(always)]
fn match_prefix_suffix_bytes(
    addr: &[u8],
    start_hex: &[u8],
    end_hex: &[u8],
    fast_fail: Option<u8>,
) -> bool {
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

    for (i, &expected) in start_hex.iter().enumerate() {
        if nybble(addr, i) != expected {
            return false;
        }
    }

    if !end_hex.is_empty() {
        let suffix_start = 40 - end_hex.len();
        for (i, &expected) in end_hex.iter().enumerate() {
            if nybble(addr, suffix_start + i) != expected {
                return false;
            }
        }
    }

    true
}

fn format_metric(n: f64) -> String {
    if n >= 1e9 {
        format!("{:.2}G", n.algebraic_div(1e9))
    } else if n >= 1e6 {
        format!("{:.2}M", n.algebraic_div(1e6))
    } else if n >= 1e3 {
        format!("{:.2}k", n.algebraic_div(1e3))
    } else {
        format!("{:.0}", n)
    }
}

fn format_eta(secs: f64) -> String {
    if !secs.is_finite() || secs <= 0.0 {
        "∞".into()
    } else if secs < 60.0 {
        format!("{:.0}s", secs)
    } else if secs < 3600.0 {
        format!("{:.0}m", secs.algebraic_div(60.0))
    } else if secs < 86400.0 {
        format!("{:.1}h", secs.algebraic_div(3600.0))
    } else {
        format!("{:.1}d", secs.algebraic_div(86400.0))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    (args.count > 0).ok_or("Number of wallets must be greater than 0")?;
    (args.threads != Some(0)).ok_or("Thread count must be greater than 0")?;
    (args.start_pattern.len() + args.end_pattern.len() <= 40)
        .ok_or("Start and end patterns together cannot exceed 40 characters")?;

    let output_dir = args.output_dir.map_or_else(
        || {
            dirs::cache_dir()
                .map(|p| p.join("genwallet"))
                .unwrap_or_else(|| PathBuf::from("/tmp/genwallet"))
        },
        PathBuf::from,
    );

    fs::create_dir_all(&output_dir)?;

    let pattern_start = args.start_pattern.to_lowercase();
    let pattern_end = args.end_pattern.to_lowercase();
    let start_nybbles = Arc::<[u8]>::from(hex_to_nybbles(&pattern_start)?);
    let end_nybbles = Arc::<[u8]>::from(hex_to_nybbles(&pattern_end)?);

    let fast_fail_byte = (start_nybbles.len() >= 2)
        .then(|| (start_nybbles[0] << 4) | start_nybbles[1]);

    let pattern_difficulty =
        16.0_f64.powi((pattern_start.len() + pattern_end.len()) as i32);

    let thread_count = args.threads.unwrap_or_else(|| {
        thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
    });

    let password = match (args.password, args.ask_password) {
        (Some(pw), _) => pw,
        (None, true) => prompt_password("Enter password to encrypt wallets: ")?,
        (None, false) => {
            let random_password = Alphanumeric.sample_string(&mut rand::rng(), 16);
            println!("Generated random password: {random_password}");
            random_password
        }
    };

    println!(
        "Searching for {} wallet(s) with address starting with '{pattern_start}' and ending with '{pattern_end}' using {thread_count} threads",
        args.count
    );

    let found_count = Arc::new(AtomicUsize::new(0));
    let saved_count = Arc::new(AtomicUsize::new(0));
    let total_attempts = Arc::new(AtomicU64::new(0));
    let start_time = Instant::now();

    let estimate = (pattern_difficulty * args.count as f64).ceil().max(1.0) as u64;
    let pb = ProgressBar::new(estimate);
    pb.set_style(
        ProgressStyle::with_template(
            "[{elapsed_precise}] Attempts: {pos} | Found: {msg} | {per_sec} | ETA: {eta}",
        )?
        .with_key("pos", |state: &indicatif::ProgressState, w: &mut dyn std::fmt::Write| {
            write!(w, "{}", format_metric(state.pos() as f64)).unwrap()
        })
        .with_key("per_sec", |state: &indicatif::ProgressState, w: &mut dyn std::fmt::Write| {
            write!(w, "{}/s", format_metric(state.per_sec())).unwrap()
        })
        .with_key("eta", |state: &indicatif::ProgressState, w: &mut dyn std::fmt::Write| {
            write!(w, "{}", format_eta(state.eta().as_secs_f64())).unwrap()
        }),
    );
    pb.set_message(format!("0/{}", args.count));

    let monitor_found = found_count.clone();
    let monitor_attempts = total_attempts.clone();
    let monitor_args_count = args.count;
    let monitor_difficulty = pattern_difficulty;
    let monitor_pb = pb.clone();

    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(1));

            let current_found = monitor_found.load(Ordering::Relaxed);
            if current_found >= monitor_args_count {
                break;
            }

            let current_attempts = monitor_attempts.load(Ordering::Relaxed);
            let attempts_per_wallet = if current_found > 0 {
                (current_attempts as f64).algebraic_div(current_found as f64)
            } else {
                monitor_difficulty
            };
            let remaining = monitor_args_count.saturating_sub(current_found);
            let target = current_attempts
                .saturating_add(
                    attempts_per_wallet
                        .algebraic_mul(remaining as f64)
                        as u64,
                )
                .max(current_attempts.saturating_add(1));

            monitor_pb.set_length(target);
            monitor_pb.set_position(current_attempts);
            monitor_pb.set_message(format!("{}/{}", current_found, monitor_args_count));
        }
    });

    let mut master_rng = rand::rng();
    let mut handles = Vec::with_capacity(thread_count);
    for _ in 0..thread_count {
        let mut seed = [0u8; 32];
        master_rng.fill_bytes(&mut seed);

        let total_attempts = total_attempts.clone();
        let found_count = found_count.clone();
        let saved_count = saved_count.clone();
        let start_nybbles = start_nybbles.clone();
        let end_nybbles = end_nybbles.clone();
        let args_count = args.count;
        #[cfg(feature = "mnemonic")]
        let args_show_mnemonic = args.show_mnemonic;
        let password = password.clone();
        let output_dir = output_dir.clone();
        let args_show_key = args.show_key;
        let pb = pb.clone();

        handles.push(thread::spawn(move || {
            let mut rng = StdRng::from_seed(seed);

            let beta = *glv::BETA;
            // Recovers, checks and saves the key of a matching candidate. True: stop this worker.
            let on_match = |addr_bytes: &[u8], base: &Scalar, offset: u64, which: u8| -> bool {
                let matched_scalar = recover_glv_scalar(base, offset, which);
                let Some(nz) = Option::<NonZeroScalar>::from(NonZeroScalar::new(matched_scalar)) else {
                    return false;
                };
                let wallet = SimpleWallet::new(SecretKey::from(nz));

                // Always reconcile: hashed walk coords must match the recovered key's
                // address before we treat this as a vanity hit (release included).
                if wallet.address.as_slice() != addr_bytes {
                    pb.suspend(|| {
                        eprintln!(
                            "GLV verify failed (which={which}): hashed 0x{} vs key 0x{}",
                            hex::encode(addr_bytes),
                            hex::encode(wallet.address)
                        );
                    });
                    return false;
                }

                claim_and_save(
                    &wallet,
                    &password,
                    &output_dir,
                    &pb,
                    &found_count,
                    &saved_count,
                    args_count,
                    args_show_key,
                    #[cfg(feature = "mnemonic")]
                    None,
                )
            };
            let is_match = |addr: &[u8]| {
                match_prefix_suffix_bytes(addr, &start_nybbles, &end_nybbles, fast_fail_byte)
            };

            // 8 walks per thread in AVX-512 IFMA lanes, each from its own random key.
            #[cfg(ifma)]
            let (bases, mut walker, beta8, mut hashes) = {
                let bases: [Scalar; ifma_walk::LANES] = core::array::from_fn(|_| random_scalar(&mut rng));
                let starts = bases.map(|k| ProjectivePoint::GENERATOR * k);
                let beta8 = ifma_walk::Fe::splat(&ifma_walk::limbs52(&ifma_walk::words_of(&beta)));
                (bases, ifma_walk::Walker8::new(&starts), beta8, [[[0u8; 32]; 8]; 6])
            };
            #[cfg(ifma)]
            const BATCH_SIZE: usize = ifma_walk::BATCH;
            #[cfg(ifma)]
            const WALK_ADDRS_PER_STEP: u64 = ifma_walk::LANES as u64 * GLV_PER_POINT;

            #[cfg(not(ifma))]
            let (base, mut walker, mut affine_points, simd, mut lanes, mut hashes) = {
                let base = random_scalar(&mut rng);
                (
                    base,
                    Walker::new(&(ProjectivePoint::GENERATOR * base)),
                    Walker::new_batch_buffer(),
                    keccak_x8::simd_available(),
                    [[[0u64; 8]; 8]; BATCHES_PER_FILL],
                    [[0u8; 32]; 8],
                )
            };
            #[cfg(not(ifma))]
            const BATCH_SIZE: usize = ec_walk::BATCH;
            #[cfg(not(ifma))]
            const WALK_ADDRS_PER_STEP: u64 = GLV_PER_POINT;

            let mut local_steps: u64 = 0;

            // Steps between progress reports and stop checks (~0.1 s or less of work): a
            // mnemonic step is one slow BIP32 derivation, so it checks far more often.
            const WALK_REPORT_EVERY: u64 = 1_572_864 / WALK_ADDRS_PER_STEP;
            const _: () = assert!(WALK_REPORT_EVERY % BATCH_SIZE as u64 == 0);
            #[cfg(feature = "mnemonic")]
            let (addrs_per_step, report_every): (u64, u64) = if args_show_mnemonic {
                (1, 256)
            } else {
                (WALK_ADDRS_PER_STEP, WALK_REPORT_EVERY)
            };
            #[cfg(not(feature = "mnemonic"))]
            let (addrs_per_step, report_every): (u64, u64) = (WALK_ADDRS_PER_STEP, WALK_REPORT_EVERY);

            loop {
                if local_steps % report_every == 0 && local_steps > 0 {
                    total_attempts.fetch_add(report_every * addrs_per_step, Ordering::Relaxed);
                    if found_count.load(Ordering::Acquire) >= args_count {
                        break;
                    }
                }
                #[cfg(feature = "mnemonic")]
                if args_show_mnemonic {
                    // 16 bytes → BIP39 12-word mnemonic (WordCount::Words12).
                    let mut entropy = [0u8; 16];
                    rng.fill_bytes(&mut entropy);
                    if let Ok(mnemonic) = Mnemonic::from_entropy(&entropy)
                        && let Ok(wallet) = SimpleWallet::from_mnemonic(&mnemonic)
                        && match_prefix_suffix_bytes(
                            &wallet.address,
                            &start_nybbles,
                            &end_nybbles,
                            fast_fail_byte,
                        )
                        && claim_and_save(
                            &wallet,
                            &password,
                            &output_dir,
                            &pb,
                            &found_count,
                            &saved_count,
                            args_count,
                            true,
                            Some(&mnemonic),
                        )
                    {
                        break;
                    }
                    local_steps += 1;
                    continue;
                }

                #[cfg(ifma)]
                {
                    let mut stop = false;
                    walker.next_batch(|i, x, y| {
                        if stop {
                            return;
                        }
                        ifma_walk::glv_hashes(x, y, &beta8, &mut hashes);
                        for (which, lane_hashes) in hashes.iter().enumerate() {
                            for (lane, hash) in lane_hashes.iter().enumerate() {
                                let addr = &hash[12..];
                                if is_match(addr)
                                    && on_match(addr, &bases[lane], local_steps + i as u64, which as u8)
                                {
                                    stop = true;
                                    return;
                                }
                            }
                        }
                    });
                    if stop {
                        return;
                    }
                }

                #[cfg(not(ifma))]
                {
                    walker.next_batch(&mut affine_points);
                    const _: () = assert!(BATCH_SIZE % POINTS_PER_FILL == 0);
                    for (group, points) in affine_points.chunks_exact(POINTS_PER_FILL).enumerate() {
                        fill_lanes(points, &beta, &mut lanes);
                        for (batch, batch_lanes) in lanes.iter().enumerate() {
                            keccak256_x8(batch_lanes, &mut hashes, simd);
                            for (m, hash) in hashes.iter().enumerate() {
                                let addr = &hash[12..];
                                if !is_match(addr) {
                                    continue;
                                }
                                let c = batch * 8 + m;
                                let i = group * POINTS_PER_FILL + c / glv::PER_POINT;
                                let which = (c % glv::PER_POINT) as u8;
                                if on_match(addr, &base, local_steps + i as u64, which) {
                                    return;
                                }
                            }
                        }
                    }
                }

                local_steps += BATCH_SIZE as u64;
            }
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }

    pb.finish_and_clear();

    let elapsed = start_time.elapsed();
    let total_attempts = total_attempts.load(Ordering::Relaxed);
    let found = saved_count.load(Ordering::Relaxed);
    let rate = (total_attempts as f64).algebraic_div(elapsed.as_secs_f64());

    let mut num_buf = NumBuffer::new();
    println!("\n=== Summary ===");
    println!(
        "Generated {} wallet(s) successfully",
        (found as u64).format_into(&mut num_buf)
    );
    println!(
        "Total attempts: {}M",
        (total_attempts / 1_000_000).format_into(&mut num_buf)
    );
    println!(
        "Average rate: {:.0}K attempts/second",
        rate.algebraic_div(1_000.0)
    );
    if args.count > 1 && found == args.count {
        println!("All wallets saved to: {}", output_dir.display());
    }
    println!("\nTotal time: {elapsed:.2?}");

    (found == args.count)
        .ok_or_else(|| format!("Saved {found} of {} wallet(s)", args.count))?;
    Ok(())
}

#[cfg(test)]
mod glv_tests {
    use super::*;
    use crate::ec_walk::Walker;
    use crate::glv::{BATCHES_PER_FILL, POINTS_PER_FILL, fill_lanes};
    use crate::keccak_x8::keccak256_x8;

    /// Well-known vector: `abandon ×11 about` at m/44'/60'/0'/0/0 → `0x9858effd…da94`.
    #[cfg(feature = "mnemonic")]
    #[test]
    fn bip44_path_derives_secret_key() {
        let mnemonic = Mnemonic::from_entropy(&[0u8; 16]).expect("entropy");
        let wallet = SimpleWallet::from_mnemonic(&mnemonic).expect("derive");
        assert_eq!(
            hex::encode(wallet.address),
            "9858effd232b4033e47d90003d41ec34ecaeda94"
        );
    }

    /// Well-known vector: secp256k1 privkey `1` → `0x7e5f4552…5bdf`.
    #[test]
    fn ethereum_address_privkey_one() {
        let mut bytes = [0u8; 32];
        bytes[31] = 1;
        let wallet = SimpleWallet::new(SecretKey::from_slice(&bytes).unwrap());
        assert_eq!(
            hex::encode(wallet.address),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
    }

    /// Walk → GLV coords → keccak_x8 → recover → SimpleWallet address.
    #[test]
    fn walk_glv_keccak_x8_recovers_matching_address() {
        let base = Scalar::from(0x1111_2222_3333_4444u64);
        let start = ProjectivePoint::GENERATOR * base;
        let mut walker = Walker::new(&start);
        let mut batch = Walker::new_batch_buffer();
        walker.next_batch(&mut batch);

        let beta = *glv::BETA;
        let mut lanes = [[[0u64; 8]; 8]; BATCHES_PER_FILL];
        let mut hashes = [[0u8; 32]; 8];
        let mut checked = 0;
        for (group, points) in batch.chunks_exact(POINTS_PER_FILL).enumerate() {
            fill_lanes(points, &beta, &mut lanes);
            for (b, batch_lanes) in lanes.iter().enumerate() {
                // AVX-512 (when present) on every group; the keccak-asm fallback on the first few.
                for use_simd in [true, false] {
                    if !use_simd && group >= 4 {
                        continue;
                    }
                    let simd = use_simd && keccak_x8::simd_available();
                    keccak256_x8(batch_lanes, &mut hashes, simd);
                    for (m, hash) in hashes.iter().enumerate() {
                        let c = b * 8 + m;
                        let i = group * POINTS_PER_FILL + c / glv::PER_POINT;
                        let which = (c % glv::PER_POINT) as u8;
                        let recovered = recover_glv_scalar(&base, i as u64, which);
                        let nz = NonZeroScalar::new(recovered).expect("nonzero");
                        let wallet = SimpleWallet::new(SecretKey::from(nz));
                        assert_eq!(wallet.address.as_slice(), &hash[12..], "mismatch i={i} which={which} simd={simd}");
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked >= ec_walk::BATCH * glv::PER_POINT);
    }

    /// 8-lane IFMA walk → GLV hashes → recover from the lane's own base → SimpleWallet
    /// address, for the first 64 points of a batch in every lane (3072 candidates).
    #[cfg(ifma)]
    #[test]
    fn ifma_walk_glv_recovers_matching_address() {
        let bases: [Scalar; ifma_walk::LANES] =
            core::array::from_fn(|l| Scalar::from(0x1111_2222_3333_4444u64) * Scalar::from(l as u64 + 7));
        let mut walker = ifma_walk::Walker8::new(&bases.map(|k| ProjectivePoint::GENERATOR * k));
        let beta8 = ifma_walk::Fe::splat(&ifma_walk::limbs52(&ifma_walk::words_of(&glv::BETA)));
        let mut hashes = [[[0u8; 32]; 8]; 6];
        let mut checked = 0;
        // Second batch, so the offset includes a whole batch.
        walker.next_batch(|_, _, _| {});
        walker.next_batch(|i, x, y| {
            if i >= 64 {
                return;
            }
            ifma_walk::glv_hashes(x, y, &beta8, &mut hashes);
            for (which, lane_hashes) in hashes.iter().enumerate() {
                for (lane, hash) in lane_hashes.iter().enumerate() {
                    let offset = (ifma_walk::BATCH + i) as u64;
                    let k = recover_glv_scalar(&bases[lane], offset, which as u8);
                    let wallet = SimpleWallet::new(SecretKey::from(NonZeroScalar::new(k).expect("nonzero")));
                    assert_eq!(wallet.address.as_slice(), &hash[12..], "lane {lane} i {i} which {which}");
                    checked += 1;
                }
            }
        });
        assert_eq!(checked, 64 * 6 * ifma_walk::LANES);
    }

    /// Web3 keystores use AES-128-CTR with a 128-bit counter: block 2 of the key must use
    /// iv + 1 with the carry, also when the IV's low 32 bits are all ones.
    #[test]
    fn keystore_ctr_carries_past_low_32_bits() {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        let key = [7u8; 16];
        let mut iv = [0x5au8; 16];
        iv[12..].copy_from_slice(&[0xff; 4]);
        let pk = [0x11u8; 32];
        let aes = Aes128::new(&key.into());
        let mut want = pk;
        for (n, chunk) in want.chunks_mut(16).enumerate() {
            let mut block = (u128::from_be_bytes(iv) + n as u128).to_be_bytes().into();
            aes.encrypt_block(&mut block);
            chunk.iter_mut().zip(block.iter()).for_each(|(c, k)| *c ^= k);
        }
        assert_eq!(encrypt_private_key(&key, &iv, pk), want);
    }

    /// geth and foundry parse the keystore `id` as a UUID.
    #[test]
    fn keystore_id_is_uuid_v4() {
        let id = keystore_id(&mut rand::rng());
        let groups: Vec<&str> = id.split('-').collect();
        assert_eq!(groups.iter().map(|g| g.len()).collect::<Vec<_>>(), [8, 4, 4, 4, 12], "{id}");
        assert!(id.bytes().all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{id}");
        assert!(groups[2].starts_with('4'), "{id}");
        assert!("89ab".contains(&groups[3][..1]), "{id}");
    }

    #[test]
    fn pattern_rejects_non_hex() {
        assert_eq!(hex_to_nybbles("aB09"), Ok(vec![0xa, 0xb, 0, 9]));
        for bad in ["0xabc", "dead beef", "g", "o0"] {
            assert!(hex_to_nybbles(bad).is_err(), "{bad}");
        }
    }

    /// The thread that saves the last wanted wallet stops at once.
    #[test]
    fn claim_and_save_stops_after_last_wallet() {
        let dir = std::env::temp_dir().join(format!("genwallet-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut bytes = [0u8; 32];
        bytes[31] = 1;
        let wallet = SimpleWallet::new(SecretKey::from_slice(&bytes).unwrap());
        let (found, saved) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let stop = claim_and_save(
            &wallet, "x", &dir, &ProgressBar::hidden(), &found, &saved, 1, false,
            #[cfg(feature = "mnemonic")]
            None,
        );
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(saved.load(Ordering::Relaxed), 1);
        assert!(stop);
    }
}
