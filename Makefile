.PHONY: build release test install clean check fmt clippy

# Default target
all: build

## build — debug build (fast compile)
build:
	cargo build

## release — optimized release build with LTO
release:
	cargo build --release

## test — run all tests
test:
	cargo test

## check — type-check without producing a binary (fast)
check:
	cargo check

## fmt — format source code
fmt:
	cargo fmt

## clippy — run linter
clippy:
	cargo clippy -- -D warnings

## install — install to ~/.cargo/bin
install:
	cargo install --path .

## clean — remove build artifacts
clean:
	cargo clean

## help — list available targets
help:
	@grep -E '^## ' Makefile | sed 's/## //'
