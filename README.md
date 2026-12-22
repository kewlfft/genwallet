# genwallet

Ethereum wallet generator with pattern matching.

## Build

Requires **Rust 1.100+** and **x86_64 with AVX2** (Intel Haswell / AMD Excavator or newer). Build on the machine that runs it: `.cargo/config.toml` sets `target-cpu=native`, and AVX-512 (IFMA) CPUs get faster code paths.

```bash
cargo build --release
```

To search on OpenCL GPUs (NVIDIA, AMD, Intel) as well as the CPU, add the `gpu` feature. It needs a GPU driver with OpenCL at run time, and nothing extra to build:

```bash
cargo build --release --features gpu
```

The driver compiles the GPU kernel on first use, which can take about 10 seconds; the CPU searches meanwhile. A laptop with an i7-11800H and an NVIDIA T1200 does about 145M addresses/s on the CPU and 420M/s on both.

Mnemonic search (`--show-mnemonic`) is optional:

```bash
cargo build --release --features mnemonic
```

## Usage

```bash
./target/release/genwallet --start abc --end def --wallets 1
```

Add `--case-sensitive` (`-c`) to match upper and lower case as well, as addresses are written with their EIP-55 checksum. With the `gpu` feature, `--no-gpu` searches on the CPU only.

## Security

- Generated wallets are encrypted with passwords
- Private keys are redacted by default
- Use `--show-key` to print the full private key (default is redacted)
- Private keys never reach the GPU: it only gets public points, and every key is checked on the CPU
