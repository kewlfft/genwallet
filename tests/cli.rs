//! Runs the built binary for exit codes and error paths, killed after 60 s.
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

fn genwallet(args: &[&str]) -> Output {
    Command::new("timeout")
        .args(["-s", "KILL", "60", env!("CARGO_BIN_EXE_genwallet")])
        .args(args)
        .output()
        .expect("run genwallet")
}

fn out_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A found wallet whose keystore cannot be written must not be lost: the full key goes
/// to stderr and the run fails.
#[test]
fn failed_save_prints_key_and_fails() {
    let dir = out_dir("readonly-out");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    // Root ignores the mode: nothing to test then.
    let writable = std::fs::write(dir.join("probe"), b"").is_ok();
    let out = (!writable).then(|| genwallet(&["-s", "a", "-p", "x", "-t", "1", "-o", dir.to_str().unwrap()]));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let Some(out) = out else { return };
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "exit {:?}", out.status);
    let key = stderr
        .lines()
        .find_map(|l| l.strip_prefix("PrivateKey: "))
        .unwrap_or_else(|| panic!("no key in stderr: {stderr}"));
    assert!(key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()), "{key}");
}

#[test]
fn rejects_bad_arguments() {
    let dir = out_dir("bad-args");
    let forty = "a".repeat(40);
    for (args, why) in [
        (&["-s", "0xab"][..], "hex digits"),
        (&["-t", "0"], "Thread count"),
        (&["-s", &forty[..30], "-e", &forty[..11]], "together cannot exceed"),
    ] {
        let out = genwallet(&[args, &["-p", "x", "-o", dir.to_str().unwrap()]].concat());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && stderr.contains(why), "{args:?} exit {:?}: {stderr}", out.status);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
