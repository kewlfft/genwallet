# genwallet

Ethereum wallet generator with pattern matching.

## Build

Requires **Rust 1.100+** and **x86_64** (Intel/AMD; uses `keccak-asm`).

```bash
cargo build --release
```

Mnemonic search (`--show-mnemonic`) is optional:

```bash
cargo build --release --features mnemonic
```

## Usage

```bash
./target/release/genwallet --start abc --end def --count 1
```
## Security

- Generated wallets are encrypted with passwords
- Private keys are redacted by default
- Use `--show-key` to print the full private key (default is redacted) 