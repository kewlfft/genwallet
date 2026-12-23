#[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
compile_error!("genwallet requires x86_64 with AVX2 (Intel Haswell / AMD Excavator or newer), built with target-cpu=native");

use k256::{NonZeroScalar, ProjectivePoint, Scalar, SecretKey};
use k256::elliptic_curve::Generate;
use k256::elliptic_curve::point::AffineCoordinates;

use rand::distr::{Alphanumeric, SampleString};
use rand::Rng;
use scrypt::{scrypt, Params as ScryptParams};
use aes::Aes128;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};

use std::sync::atomic::{AtomicUsize, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use clap::Parser;
use std::fs;
use std::path::{Path, PathBuf};
use rpassword::prompt_password;
use std::thread::{self, Thread};
use keccak_asm::{Digest, Keccak256};
use indicatif::{ProgressBar, ProgressStyle};

// The build target picks the hot path (AVX2 is required, see above). `ifma` (set by
// build.rs): AVX-512 IFMA + BW, so the walk runs 8 lanes on `ifma_walk`; otherwise (AVX2
// or AVX-512 without IFMA) one scalar walk on `ec_walk` + `glv`. `keccak_x8` hashes on
// AVX-512F when present, else AVX2.
#[cfg_attr(ifma, allow(dead_code))]
mod ec_walk;
#[cfg_attr(ifma, allow(dead_code))]
mod glv;
#[cfg(feature = "gpu")]
mod gpu;
#[cfg(ifma)]
mod ifma_walk;
mod keccak_x8;
mod pattern;
use glv::GlvWalk;
#[cfg(not(ifma))]
use glv::ScalarWalk as Walk;
#[cfg(ifma)]
use ifma_walk::Walker8 as Walk;
use pattern::{Pattern, checksummed};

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

    /// Match the letter case of the pattern too (EIP-55 checksum)
    #[arg(short = 'c', long = "case-sensitive")]
    case_sensitive: bool,

    /// Search on the CPU only
    #[cfg(feature = "gpu")]
    #[arg(long = "no-gpu")]
    no_gpu: bool,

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
}

fn hex(b: impl AsRef<[u8]>) -> String { b.as_ref().iter().map(|x| format!("{x:02x}")).collect() }

fn redact_private_key(private_key: &str) -> String {
    format!("{}...{}", &private_key[..4], &private_key[private_key.len() - 4..])
}

fn save_encrypted_wallet(
    wallet: &SimpleWallet,
    password: &str,
    output_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let addr = hex(wallet.address);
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

    let ciphertext = encrypt_private_key(derived_key[..16].try_into().unwrap(), &iv, private_key_bytes);

    let mut mac_hasher = Keccak256::new();
    mac_hasher.update(&derived_key[16..32]);
    mac_hasher.update(&ciphertext);
    let mac = mac_hasher.finalize();

    let id = keystore_id(&mut rng);

    // serde_json's pretty layout (keys sorted), as earlier versions wrote it.
    let (ct, iv, salt, mac) = (hex(ciphertext), hex(iv), hex(salt), hex(mac));
    fs::write(&file_path, format!(
        r#"{{
  "address": "0x{addr}",
  "crypto": {{
    "cipher": "aes-128-ctr",
    "cipherparams": {{
      "iv": "{iv}"
    }},
    "ciphertext": "{ct}",
    "kdf": "scrypt",
    "kdfparams": {{
      "dklen": 32,
      "n": 262144,
      "p": 1,
      "r": 8,
      "salt": "{salt}"
    }},
    "mac": "{mac}"
  }},
  "id": "{id}",
  "version": 3
}}"#
    ))?;
    Ok(file_path)
}

/// AES-128-CTR as Web3 keystores define it: the whole 16-byte IV is the big-endian counter.
fn encrypt_private_key(key: &[u8; 16], iv: &[u8; 16], mut private_key: [u8; 32]) -> [u8; 32] {
    Ctr128BE::<Aes128>::new(key.into(), iv.into()).apply_keystream(&mut private_key);
    private_key
}

/// Random (v4) UUID: geth and foundry refuse a keystore whose `id` is not one.
fn keystore_id(rng: &mut impl Rng) -> String {
    let mut b = [0u8; 16];
    rng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// Everything the search threads share.
struct Search {
    pattern: Pattern,
    count: usize,
    password: String,
    output_dir: PathBuf,
    show_key: bool,
    pb: ProgressBar,
    /// Woken by [`Search::report`].
    main: Thread,
    attempts: AtomicU64,
    /// GPUs whose driver is still compiling the kernel.
    compiling: AtomicUsize,
    /// Result slots claimed, then wallets reported and wallets saved.
    claimed: AtomicUsize,
    reported: AtomicUsize,
    saved: AtomicUsize,
}

impl Search {
    fn done(&self) -> bool {
        self.claimed.load(Ordering::Relaxed) >= self.count
    }

    /// Walks from random keys until enough wallets are found. Every match starts over from
    /// new keys: wallets from one walk would have related private keys.
    fn walk<W: GlvWalk>(&self) {
        while !self.done() {
            let bases: Vec<Scalar> = (0..W::LANES).map(|_| random_scalar()).collect();
            let mut walk = W::new(&bases.iter().map(|k| ProjectivePoint::GENERATOR * k).collect::<Vec<_>>());
            let mut offset = 0;
            let mut matched = false;
            while !matched && !self.done() {
                matched = walk.next_hashes(|lane, i, which, hash| {
                    self.pattern.matches(&address_from_keccak(hash)) && {
                        self.on_match(&bases[lane], offset + i as u64, which);
                        true
                    }
                });
                self.attempts.fetch_add(W::ADDRS, Ordering::Relaxed);
                offset += ec_walk::BATCH as u64;
            }
        }
    }

    /// Searches on a GPU until enough wallets are found, one random key per launch.
    #[cfg(feature = "gpu")]
    fn gpu(&self, device: gpu::DeviceId) -> gpu::Result<()> {
        self.compiling.fetch_add(1, Ordering::Relaxed);
        let gpu = gpu::Gpu::new(device, gpu::SEARCH);
        self.compiling.fetch_sub(1, Ordering::Relaxed);
        let mut gpu = gpu?;
        while !self.done() {
            let base = random_scalar();
            let hits = gpu.launch(&self.pattern, &base, |addrs| {
                self.attempts.fetch_add(addrs, Ordering::Relaxed);
            })?;
            // Only one: the others' private keys would be related to it.
            if let Some(hit) = hits.first() {
                self.on_match(&base, hit.offset, hit.which as u8);
            }
        }
        Ok(())
    }

    /// Recovers, checks and reports the key of a matching candidate.
    fn on_match(&self, base: &Scalar, offset: u64, which: u8) {
        let key = glv::recover_scalar(base, offset, which);
        let Some(key) = NonZeroScalar::new(key).into_option() else { return };
        let wallet = SimpleWallet::new(SecretKey::from(key));
        // Always check the recovered key's own address, not just the walk's.
        if self.pattern.matches(&wallet.address) {
            self.report(&wallet);
        } else {
            self.pb.suspend(|| eprintln!("GLV verify failed: key gives {} (which={which})", checksummed(&wallet.address)));
        }
    }

    /// Claims a result slot, if any is left, then encrypts, saves and prints the wallet. One
    /// that cannot be saved is printed in full to stderr so it is not lost.
    fn report(&self, wallet: &SimpleWallet) {
        let idx = self.claimed.fetch_add(1, Ordering::Relaxed);
        if idx >= self.count {
            return;
        }
        let result = save_encrypted_wallet(wallet, &self.password, &self.output_dir);
        let address = checksummed(&wallet.address);
        let key = hex(wallet.to_bytes());
        self.pb.suspend(|| match result {
            Ok(path) => {
                let key = if self.show_key { key } else { redact_private_key(&key) };
                println!("\n🎉 Found wallet {} of {}", idx + 1, self.count);
                println!("Address:    {address}\nPrivateKey: {key}");
                println!("Saved to:   {}\n---", path.display());
                self.saved.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                eprintln!("\nError: could not save wallet {}: {e}", idx + 1);
                eprintln!("Address:    {address}\nPrivateKey: {key}");
            }
        });
        self.reported.fetch_add(1, Ordering::Release);
        self.main.unpark();
    }

    /// Shows progress until every wanted wallet is reported.
    fn monitor(&self) {
        let (mut last, mut seen, mut rate) = (Instant::now(), 0.0, 0.0);
        while self.reported.load(Ordering::Acquire) < self.count {
            thread::park_timeout(Duration::from_secs(1));
            let dt = last.elapsed().as_secs_f64();
            last = Instant::now();
            let attempts = self.attempts.load(Ordering::Relaxed) as f64;
            // The current speed, smoothed over about 3 seconds.
            let weight = if rate == 0.0 { 1.0 } else { 1.0 - (-dt / 3.0).exp() };
            rate += ((attempts - seen) / dt - rate) * weight;
            seen = attempts;
            let found = self.reported.load(Ordering::Acquire);
            // Expected time left; past attempts do not count towards the next match.
            let eta = self.pattern.difficulty() * (self.count - found) as f64 / rate;
            let compiling = self.compiling.load(Ordering::Relaxed) > 0;
            self.pb.set_message(format!(
                "Attempts: {} | Found: {found}/{} | {}/s | ETA: {}{}",
                format_metric(attempts), self.count, format_metric(rate), format_eta(eta),
                if compiling { " | GPU code compiling (first run only)" } else { "" }
            ));
        }
        self.pb.finish_and_clear();
    }
}

/// Uniform key in (0, n) (rejection sampling, never a fixed fallback key).
fn random_scalar() -> Scalar {
    *NonZeroScalar::generate_from_rng(&mut rand::rng())
}

fn format_metric(n: f64) -> String {
    if n >= 1e9 {
        format!("{:.2}G", n / 1e9)
    } else if n >= 1e6 {
        format!("{:.2}M", n / 1e6)
    } else if n >= 1e3 {
        format!("{:.2}k", n / 1e3)
    } else {
        format!("{:.0}", n)
    }
}

fn format_eta(secs: f64) -> String {
    if !secs.is_finite() {
        "∞".into()
    } else if secs < 60.0 {
        format!("{:.0}s", secs)
    } else if secs < 3600.0 {
        format!("{:.0}m", secs / 60.0)
    } else if secs < 86400.0 {
        format!("{:.1}h", secs / 3600.0)
    } else {
        format!("{:.1}d", secs / 86400.0)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    (args.count > 0).ok_or("Number of wallets must be greater than 0")?;
    (args.threads != Some(0)).ok_or("Thread count must be greater than 0")?;
    let pattern = Pattern::new(&args.start_pattern, &args.end_pattern, args.case_sensitive)?;

    let output_dir = args.output_dir.map(PathBuf::from)
        .or_else(|| {
            let cache = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);
            Some(cache.or_else(|| Some(std::env::home_dir()?.join(".cache")))?.join("genwallet"))
        })
        .ok_or("No home directory to save wallets in: use --output-dir")?;
    fs::create_dir_all(&output_dir)?;

    let thread_count = args.threads.unwrap_or_else(|| thread::available_parallelism().map_or(1, |n| n.get()));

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
        "Searching for {} wallet(s) with address starting with '{}' and ending with '{}' using {thread_count} threads",
        args.count, args.start_pattern, args.end_pattern
    );

    let pb = ProgressBar::new_spinner().with_style(ProgressStyle::with_template("[{elapsed_precise}] {msg}")?);

    // Leaked: the threads use it until the process exits.
    let search: &'static Search = Box::leak(Box::new(Search {
        pattern,
        count: args.count,
        password,
        output_dir,
        show_key: args.show_key,
        pb,
        main: thread::current(),
        attempts: AtomicU64::new(0),
        compiling: AtomicUsize::new(0),
        claimed: AtomicUsize::new(0),
        reported: AtomicUsize::new(0),
        saved: AtomicUsize::new(0),
    }));

    let start_time = Instant::now();
    for _ in 0..thread_count {
        thread::spawn(|| search.walk::<Walk>());
    }
    #[cfg(feature = "gpu")]
    if !args.no_gpu {
        for (device, name) in gpu::devices() {
            println!("Also using GPU {name}");
            thread::spawn(move || {
                if let Err(e) = search.gpu(device) {
                    search.pb.suspend(|| eprintln!("GPU {name} stopped: {e}"));
                }
            });
        }
    }
    search.monitor();

    let elapsed = start_time.elapsed();
    let attempts = search.attempts.load(Ordering::Relaxed);
    let saved = search.saved.load(Ordering::Relaxed);

    println!("\n=== Summary ===");
    println!("Generated {saved} wallet(s) successfully");
    println!("Total attempts: {}M", attempts / 1_000_000);
    println!("Average rate: {:.0}K attempts/second", attempts as f64 / elapsed.as_secs_f64() / 1e3);
    if args.count > 1 && saved == args.count {
        println!("All wallets saved to: {}", search.output_dir.display());
    }
    println!("\nTotal time: {elapsed:.2?}");

    (saved == args.count).ok_or_else(|| format!("Saved {saved} of {} wallet(s)", args.count))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Well-known vector: secp256k1 privkey `1` → `0x7e5f4552…5bdf`.
    #[test]
    fn ethereum_address_privkey_one() {
        let mut bytes = [0u8; 32];
        bytes[31] = 1;
        let wallet = SimpleWallet::new(SecretKey::from_slice(&bytes).unwrap());
        assert_eq!(
            hex(wallet.address),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
    }

    /// Every candidate of a walk's second batch (so offsets include a whole batch) hashes to
    /// the address of the key recovered from its lane's own base.
    fn walk_recovers_matching_addresses<W: GlvWalk>() {
        let bases: Vec<Scalar> =
            (0..W::LANES as u64).map(|l| Scalar::from(0x1111_2222_3333_4444u64) * Scalar::from(l + 7)).collect();
        let mut walk = W::new(&bases.iter().map(|k| ProjectivePoint::GENERATOR * k).collect::<Vec<_>>());
        let mut checked = 0;
        assert!(!walk.next_hashes(|_, _, _, _| false));
        walk.next_hashes(|lane, i, which, hash| {
            let k = glv::recover_scalar(&bases[lane], (ec_walk::BATCH + i) as u64, which);
            let wallet = SimpleWallet::new(SecretKey::from(NonZeroScalar::new(k).expect("nonzero")));
            assert_eq!(wallet.address, address_from_keccak(hash), "lane {lane} i {i} which {which}");
            checked += 1;
            checked == 12288
        });
        assert_eq!(checked, 12288);
    }

    #[test]
    fn scalar_walk_recovers_matching_addresses() {
        walk_recovers_matching_addresses::<glv::ScalarWalk>();
    }

    #[cfg(ifma)]
    #[test]
    fn ifma_walk_recovers_matching_addresses() {
        walk_recovers_matching_addresses::<ifma_walk::Walker8>();
    }

    /// Web3 keystores use AES-128-CTR with a 128-bit counter: block 2 of the key must use
    /// iv + 1 with the carry, also when the IV's low 32 bits are all ones.
    #[test]
    fn keystore_ctr_carries_past_low_32_bits() {
        let mut iv = [0x5au8; 16];
        iv[12..].copy_from_slice(&[0xff; 4]);
        // Known answers (Ctr128BE), incl. the full wrap: pins the counter width and order.
        let want = "92ce69c69190cc7cc9798d621d3db6cb0f1bbadd9a50ed3f0befa1318e490702";
        assert_eq!(hex(encrypt_private_key(&[7; 16], &iv, [0x11; 32])), want);
        let want = "3dffe69ca401ced4ad22342c9a920e845d92a0581ac0b63d42568957995480be";
        assert_eq!(hex(encrypt_private_key(&[7; 16], &[0xff; 16], [0x11; 32])), want);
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
}
