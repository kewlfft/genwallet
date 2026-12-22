# genwallet

Ethereum wallet generator with pattern matching.

## Build

Requires **Rust 1.100+** and **x86_64 with AVX2** (Intel Haswell / AMD Excavator or newer). Build on the machine that runs it: `.cargo/config.toml` sets `target-cpu=native`, and AVX-512 (IFMA) CPUs get faster code paths.

```bash
cargo build --release
```

Mnemonic search (`--show-mnemonic`) is optional:

```bash
cargo build --release --features mnemonic
```

## Usage

```bash
./target/release/genwallet --start abc --end def --wallets 1
```
## Security

- Generated wallets are encrypted with passwords
- Private keys are redacted by default
- Use `--show-key` to print the full private key (default is redacted) 