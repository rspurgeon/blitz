# AGENT.md — blitz

Reference file for AI coding agents working on this repository.

## What this project is

`blitz` is a streaming sensitive-data redaction CLI written in Rust. It reads lines from stdin, redacts secrets in-flight, and writes sanitized output to stdout. The redaction placeholder is `<BLITZ>`. No data is ever accumulated — it processes one line at a time.

## Project layout

```
src/
  main.rs       — entry point: streaming I/O loop
  processor.rs  — Processor struct with PEM state machine + inline pattern replacement
  patterns.rs   — all regex definitions, compiled once at startup via once_cell
tests/
  integration.rs — 19 end-to-end integration tests, spawn the compiled binary
Cargo.toml      — regex + once_cell dependencies; release profile has LTO
Makefile        — convenience targets (build, release, test, install, clean, check, fmt, clippy)
```

## Architecture summary

**main.rs**: Locks stdin/stdout once, wraps in 64KB `BufReader`/`BufWriter`. Uses `read_line` (not `.lines()`) to preserve original `\r\n` vs `\n` endings. Strips the trailing newline chars before passing to `Processor`, then reattaches the original ending to output.

**patterns.rs**: Defines a `Patterns` struct holding:
- `inline: Vec<(Regex, &'static str)>` — compiled regex + replacement template pairs
- `pem_begin: Regex` — matches `-----BEGIN ...-----` lines
- `pem_end: Regex` — matches `-----END ...-----` lines

All patterns are compiled once in a `once_cell::sync::Lazy<Patterns>` static.

**processor.rs**: `Processor` struct holds a `&'static Patterns` reference and a `bool` PEM state flag.

`process_line<'a>(&mut self, line: &'a str) -> Cow<'a, str>`:
- If `in_pem_block`: suppress lines by returning `Cow::Borrowed("")`; on `pem_end` match, clear the flag and suppress the END line too
- If `pem_begin` matches: set flag, return `Cow::Owned("<BLITZ>")`
- Otherwise: iterate inline patterns calling `replace_all`; only upgrade from `Cow::Borrowed` to `Cow::Owned` when a replacement actually occurs (zero allocation for clean lines)

## Critical gotchas

**Raw string literals and double quotes**: Rust raw strings `r"..."` cannot contain `\"`. When a regex needs a literal `"` inside a character class (e.g., `['"]`), use `r#"..."#` instead. The generic key/token assignment pattern already does this.

**Pattern order matters**: The HTTP `Authorization` header pattern must appear *before* the standalone Bearer pattern in the `inline` vec. Otherwise a `Bearer` token in an `Authorization` header gets double-replaced.

**PEM block output**: The BEGIN line → `<BLITZ>`. Every subsequent line (content + END) → empty string (but the newline is reattached by main.rs, so blank lines appear in output). This is intentional — it avoids removing lines from the output stream entirely, which would shift line numbers.

**Cow semantics**: `regex::Regex::replace_all` returns `Cow::Borrowed` of the original if nothing was replaced. The processor checks this to avoid unnecessary clones.

## Adding a new pattern

1. Open `src/patterns.rs`
2. Add a new `(Regex::new(r"...").unwrap(), "replacement")` tuple to the `inline` vec
3. Use `${1}`, `${2}` etc. for capture group references in replacements (not `$1` bare — the `$` followed by a digit can be ambiguous when followed by more digits or letters)
4. Add an integration test in `tests/integration.rs` covering both that the secret is redacted and that surrounding context is preserved
5. Document the new pattern in the table in `README.md`

## Running things

```sh
make test        # cargo test
make check       # cargo check (fast type-check, no codegen)
make clippy      # cargo clippy
make fmt         # cargo fmt
make build       # debug build
make release     # optimized release build
make install     # cargo install --path .
make clean       # cargo clean
```

## Testing approach

Integration tests in `tests/integration.rs` spawn the compiled binary using `env!("CARGO_BIN_EXE_blitz")`, pipe input via stdin, and assert on stdout. Tests check:
- The raw secret is gone from output
- The `<BLITZ>` placeholder is present
- Surrounding context (key names, URLs, timestamps) is preserved
- Line endings (`\r\n`) are preserved byte-for-byte on clean lines
- PEM blocks collapse to exactly one `<BLITZ>` line

## Dependencies

- `regex = "1"` — NFA-based regex engine, no catastrophic backtracking
- `once_cell = "1"` — `Lazy<T>` for safe one-time static initialization
