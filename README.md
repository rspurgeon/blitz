# blitz

Streaming sensitive-data redaction CLI. Reads from stdin, redacts secrets line-by-line, writes sanitized output to stdout. The redaction placeholder is `<BLITZ>`.

Designed for use in shell pipelines — no data is accumulated in memory. Multi-line PEM blocks are handled via a state machine and collapse to a single `<BLITZ>` line.

## Usage

```sh
# Pipe any command output through blitz
command-that-produces-logs | blitz > sanitized.log

# Works with files too
blitz < raw.log > clean.log

# Quick test
echo "password=hunter2" | blitz
# → password=<BLITZ>

echo "Authorization: Bearer tok_abc123" | blitz
# → Authorization: Bearer <BLITZ>
```

## What gets redacted

| Pattern | Example input | Output |
|---------|--------------|--------|
| JWT | `eyJhbGci...` | `<BLITZ>` |
| Bearer token | `Bearer tok_abc123` | `Bearer <BLITZ>` |
| AWS access key | `AKIAIOSFODNN7EXAMPLE` | `<BLITZ>` |
| GitHub PAT (new) | `github_pat_11A...` | `<BLITZ>` |
| GitHub token (legacy) | `ghp_abcdef...` | `<BLITZ>` |
| Slack token | `xoxb-123-abc` | `<BLITZ>` |
| Google API key | `AIzaSy...` | `<BLITZ>` |
| Stripe key | `sk_live_...` / `pk_live_...` | `<BLITZ>` |
| Kong Konnect PAT | `kpat_VUjfjfjj...` | `<BLITZ>` |
| Kong system account PAT | `spat_4Juwjj3n...` | `<BLITZ>` |
| Password assignment | `password=secret` | `password=<BLITZ>` |
| Generic key/secret | `api_key=abc123xyz` | `api_key=<BLITZ>` |
| URL credentials | `https://user:pass@host` | `https://user:<BLITZ>@host` |
| PEM block | `-----BEGIN RSA PRIVATE KEY-----` ... | `<BLITZ>` |
| SSH public key | `ssh-rsa AAAA...` | `ssh-rsa <BLITZ>` |
| HTTP Authorization | `Authorization: Basic dXNlcjpw` | `Authorization: Basic <BLITZ>` |
| HTTP Cookie | `Cookie: session=abc; path=/` | `Cookie: <BLITZ>` |
| HTTP Set-Cookie | `Set-Cookie: token=secret; HttpOnly` | `Set-Cookie: token=<BLITZ>` |
| HTTP X-Api-Key etc. | `X-Api-Key: my-secret` | `X-Api-Key: <BLITZ>` |
| HTTP Proxy-Authorization | `Proxy-Authorization: Basic ...` | `Proxy-Authorization: <BLITZ>` |

## Building

Requires [Rust](https://rustup.rs/) 1.75 or later.

```sh
# Debug build (fast compile)
make build
# or: cargo build
# Binary at: target/debug/blitz

# Release build (optimized, LTO enabled)
make release
# or: cargo build --release
# Binary at: target/release/blitz
```

## Running tests

```sh
make test
# or: cargo test
```

## Installation

### From source — install to `~/.cargo/bin`

```sh
make install
# or: cargo install --path .
```

This puts `blitz` on your PATH (assuming `~/.cargo/bin` is in your PATH, which the Rust installer sets up by default).

### System-wide install (Linux/macOS)

```sh
make release
sudo cp target/release/blitz /usr/local/bin/blitz
```

### Verify

```sh
which blitz
echo "api_key=supersecret" | blitz
# → api_key=<BLITZ>
```

## Architecture

```
src/
  main.rs       — streaming I/O loop (64KB BufReader/BufWriter, read_line preserves \r\n)
  processor.rs  — Processor struct: PEM state machine + inline pattern chain
  patterns.rs   — all regex patterns compiled once at startup via once_cell
tests/
  integration.rs — 19 end-to-end tests using the compiled binary
```

**Performance characteristics:**
- Patterns compiled once at startup — zero per-line overhead for compilation
- `Cow<str>` throughout — no heap allocation on lines that contain no secrets
- 64 KB I/O buffers — amortizes syscall cost for high-throughput pipelines
- O(1) memory regardless of PEM block size — state machine never buffers block content

## License

MIT
