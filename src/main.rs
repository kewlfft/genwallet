#[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
compile_error!("genwallet requires x86_64 with AVX2 (Intel Haswell / AMD Excavator or newer), built with target-cpu=native");

use k256::{NonZeroScalar, ProjectivePoint, Scalar, SecretKey};
use k256::elliptic_curve::Generate;
use k256::elliptic_curve::sec1::ToSec1Point;

use rand::distr::{Alphanumeric, SampleString};
use scrypt::{scrypt, Params as ScryptParams};
use aes::Aes128;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};

use std::sync::atomic::{AtomicBool, AtomicUsize, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::time::{Duration, Instant};
use clap::Parser;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use rpassword::prompt_password;
use std::thread;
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
use pattern::{Pattern, checksummed, hex};

/// Prints a line to `stdout` or `stderr`. A closed pipe must not end the search as `println!`
/// would: found wallets are still saved.
macro_rules! say {
    ($to:ident, $($arg:tt)*) => { let _ = writeln!(std::io::$to(), $($arg)*); }
}

#[inline(always)]
fn address_from_keccak(hash: impl AsRef<[u8]>) -> [u8; 20] {
    hash.as_ref()[12..32]
        .try_into()
        .expect("keccak digest is 32 bytes")
}

fn address(key: &SecretKey) -> [u8; 20] {
    address_from_keccak(Keccak256::digest(&key.public_key().to_sec1_point(false).as_bytes()[1..]))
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
    output_dir: Option<PathBuf>,

    #[arg(short = 'n', long = "wallets", default_value = "1")]
    count: usize,

    #[arg(short = 't', long = "threads")]
    threads: Option<usize>,
}

fn redact_private_key(private_key: &str) -> String {
    format!("{}...{}", &private_key[..4], &private_key[private_key.len() - 4..])
}

fn save_encrypted_wallet(key: &SecretKey, salt: &[u8; 32], derived_key: &[u8; 32], output_dir: &Path) -> std::io::Result<PathBuf> {
    let addr = hex(address(key));
    let file_path = output_dir.join(format!("{addr}.json"));
    let iv: [u8; 16] = rand::random();

    let ciphertext = encrypt_private_key(derived_key[..16].try_into().unwrap(), &iv, key.to_bytes().into());

    let mut mac_hasher = Keccak256::new();
    mac_hasher.update(&derived_key[16..32]);
    mac_hasher.update(&ciphertext);
    let mac = mac_hasher.finalize();

    let id = keystore_id();

    // serde_json's pretty layout (keys sorted), as earlier versions wrote it.
    let (ct, iv, salt, mac) = (hex(ciphertext), hex(iv), hex(salt), hex(mac));
    // Like geth, readable by the owner only.
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file_path)?;
    file.write_all(format!(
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
    ).as_bytes())?;
    Ok(file_path)
}

/// Keystore encryption key (ethers.js-compatible scrypt: n=2^18=262144, r=8, p=1).
fn derive_key(password: &str, salt: &[u8; 32]) -> [u8; 32] {
    let mut key = [0u8; 32];
    scrypt(password.as_bytes(), salt, &ScryptParams::new(18, 8, 1).unwrap(), &mut key).unwrap();
    key
}

/// AES-128-CTR as Web3 keystores define it: the whole 16-byte IV is the big-endian counter.
fn encrypt_private_key(key: &[u8; 16], iv: &[u8; 16], mut private_key: [u8; 32]) -> [u8; 32] {
    Ctr128BE::<Aes128>::new(key.into(), iv.into()).apply_keystream(&mut private_key);
    private_key
}

/// Random (v4) UUID: geth and foundry refuse a keystore whose `id` is not one.
fn keystore_id() -> String {
    let h = hex(rand::random::<[u8; 16]>());
    let variant = ["8", "9", "a", "b"][rand::random_range(0..4)];
    format!("{}-{}-4{}-{variant}{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..])
}

/// A found wallet, saved or not.
struct Found {
    address: String,
    key: String,
    saved: std::io::Result<PathBuf>,
}

/// Everything the search threads share.
struct Search {
    pattern: Pattern,
    pb: ProgressBar,
    attempts: AtomicU64,
    /// GPUs whose driver is still compiling the kernel.
    compiling: AtomicUsize,
    /// Set once enough wallets are found.
    done: AtomicBool,
    /// Checked keys, taken by [`Search::save`].
    found: SyncSender<SecretKey>,
}

impl Search {
    fn done(&self) -> bool {
        self.done.load(Ordering::Relaxed)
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
    fn gpu(&self, device: gpu::Device) -> gpu::Result<()> {
        self.compiling.fetch_add(1, Ordering::Relaxed);
        let gpu = gpu::Gpu::new(device, gpu::SEARCH);
        self.compiling.fetch_sub(1, Ordering::Relaxed);
        let gpu = gpu?;
        while !self.done() {
            let base = random_scalar();
            let hits = gpu.launch(&self.pattern, &base, |addrs| {
                self.attempts.fetch_add(addrs, Ordering::Relaxed);
            })?;
            // Only one: the others' private keys would be related to it.
            if let Some(&hit) = hits.first() {
                self.on_match(&base, hit / 6, (hit % 6) as u8);
            }
        }
        Ok(())
    }

    /// Recovers, checks and hands over the key of a matching candidate.
    fn on_match(&self, base: &Scalar, offset: u64, which: u8) {
        let key = NonZeroScalar::new(glv::recover_scalar(base, offset, which)).expect("nonzero");
        let key = SecretKey::from(key);
        // Always check the recovered key's own address, not just the walk's.
        let address = address(&key);
        if self.pattern.matches(&address) {
            // Blocks until the saver takes it; fails once it has enough.
            let _ = self.found.send(key);
        } else {
            self.pb.suspend(|| { say!(stderr, "GLV verify failed: key gives {} (which={which})", checksummed(&address)); });
        }
    }

    /// Saves the first `count` keys. On its own thread, which prints nothing: paused output
    /// must not hold up saving.
    fn save(&self, keys: Receiver<SecretKey>, count: usize, password: &str, output_dir: &Path, results: Sender<Found>) {
        // One scrypt per run: its wallets share the password, so also the salt. Each has its own IV.
        let salt: [u8; 32] = rand::random();
        let mut derived_key = None;
        for (i, key) in (1..=count).zip(keys) {
            self.done.store(i == count, Ordering::Relaxed);
            let derived_key = derived_key.get_or_insert_with(|| derive_key(password, &salt));
            let saved = save_encrypted_wallet(&key, &salt, derived_key, output_dir);
            let _ = results.send(Found { address: checksummed(&address(&key)), key: hex(key.to_bytes()), saved });
        }
    }

    /// Waits for the next wallet, showing progress every second. `left`: wallets still wanted.
    fn next_wallet(&self, results: &Receiver<Found>, left: usize, count: usize) -> Found {
        let (mut seen, mut rate) = (self.attempts.load(Ordering::Relaxed) as f64, 0.0);
        loop {
            let start = Instant::now();
            if let Ok(found) = results.recv_timeout(Duration::from_secs(1)) {
                return found;
            }
            let dt = start.elapsed().as_secs_f64();
            let attempts = self.attempts.load(Ordering::Relaxed) as f64;
            // The current speed, smoothed over about 3 seconds.
            let weight = if rate == 0.0 { 1.0 } else { 1.0 - (-dt / 3.0).exp() };
            rate += ((attempts - seen) / dt - rate) * weight;
            seen = attempts;
            // Expected time left; past attempts do not count towards the next match.
            let eta = self.pattern.difficulty() * left as f64 / rate;
            let compiling = self.compiling.load(Ordering::Relaxed) > 0;
            self.pb.set_message(format!(
                "Attempts: {} | Found: {}/{count} | {}/s | ETA: {}{}",
                format_metric(attempts), count - left, format_metric(rate), format_eta(eta),
                if compiling { " | GPU code compiling (first run only)" } else { "" }
            ));
        }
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

    let output_dir = args.output_dir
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
            // Must be seen: without it the keystores cannot be opened.
            writeln!(std::io::stdout(), "Generated random password: {random_password}")?;
            random_password
        }
    };

    say!(
        stdout,
        "Searching for {} wallet(s) with address starting with '{}' and ending with '{}' using {thread_count} threads",
        args.count, args.start_pattern, args.end_pattern
    );

    let pb = ProgressBar::new_spinner().with_style(ProgressStyle::with_template("[{elapsed_precise}] {msg}")?);

    let (found, keys) = sync_channel(0);
    // Leaked: the threads use it until the process exits.
    let search: &'static Search = Box::leak(Box::new(Search {
        pattern,
        pb,
        attempts: AtomicU64::new(0),
        compiling: AtomicUsize::new(0),
        done: AtomicBool::new(false),
        found,
    }));

    let start_time = Instant::now();
    for _ in 0..thread_count {
        thread::spawn(|| search.walk::<Walk>());
    }
    #[cfg(feature = "gpu")]
    if !args.no_gpu {
        for (device, name) in gpu::devices() {
            say!(stdout, "Also using GPU {name}");
            thread::spawn(move || {
                if let Err(e) = search.gpu(device) {
                    search.pb.suspend(|| { say!(stderr, "GPU {name} stopped: {e}"); });
                }
            });
        }
    }

    let (results_tx, results) = channel();
    let save_dir = output_dir.clone();
    thread::spawn(move || search.save(keys, args.count, &password, &save_dir, results_tx));
    let mut saved = 0;
    for i in 1..=args.count {
        let found = search.next_wallet(&results, args.count + 1 - i, args.count);
        let (address, key) = (found.address, found.key);
        search.pb.suspend(|| match found.saved {
            Ok(path) => {
                let key = if args.show_key { key } else { redact_private_key(&key) };
                say!(stdout, "\n🎉 Found wallet {i} of {}", args.count);
                say!(stdout, "Address:    {address}\nPrivateKey: {key}\nSaved to:   {}\n---", path.display());
                saved += 1;
            }
            // Printed in full so that it is not lost.
            Err(e) => {
                say!(stderr, "\nError: could not save wallet {i}: {e}\nAddress:    {address}\nPrivateKey: {key}");
            }
        });
    }
    search.pb.finish_and_clear();

    let elapsed = start_time.elapsed();
    let attempts = search.attempts.load(Ordering::Relaxed);

    say!(stdout, "\n=== Summary ===");
    say!(stdout, "Generated {saved} wallet(s) successfully");
    say!(stdout, "Total attempts: {}M", attempts / 1_000_000);
    say!(stdout, "Average rate: {:.0}K attempts/second", attempts as f64 / elapsed.as_secs_f64() / 1e3);
    if args.count > 1 && saved == args.count {
        say!(stdout, "All wallets saved to: {}", output_dir.display());
    }
    say!(stdout, "\nTotal time: {elapsed:.2?}");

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
        let key = SecretKey::from_slice(&bytes).unwrap();
        assert_eq!(
            hex(address(&key)),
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
            let key = SecretKey::from(NonZeroScalar::new(k).expect("nonzero"));
            assert_eq!(address(&key), address_from_keccak(hash), "lane {lane} i {i} which {which}");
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
        let id = keystore_id();
        let groups: Vec<&str> = id.split('-').collect();
        assert_eq!(groups.iter().map(|g| g.len()).collect::<Vec<_>>(), [8, 4, 4, 4, 12], "{id}");
        assert!(id.bytes().all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{id}");
        assert!(groups[2].starts_with('4'), "{id}");
        assert!("89ab".contains(&groups[3][..1]), "{id}");
    }
}
