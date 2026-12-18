# Formatting, linting, tests, audits and fuzzing

[Back to README](../README.md) · [Building](build.md)

This page lists the development checks used by the project and how to run them
locally.  Run commands from the repository root (the directory containing `Cargo.toml`).

## Toolchain and one-time setup

A current stable Rust toolchain is enough for normal development.  Install the
components and tools used below:

```sh
rustup component add rustfmt clippy
cargo install cargo-audit cargo-deny cargo-fuzz
```

`cargo-fuzz` needs nightly only when using a sanitizer.  The project's fuzz
targets can also be built on stable with `-s none`.

## Formatting

Check formatting without modifying files (what CI uses):

```sh
cargo fmt --check
```

Apply formatting locally:

```sh
cargo fmt
```

The repository has no custom `rustfmt.toml`, so the default `rustfmt` style is
expected.

## Linting

Run clippy over the library, binaries, tests and examples, treating warnings as
errors:

```sh
cargo clippy --all-targets -- -D warnings
```

Apply automatic suggestions where possible:

```sh
cargo clippy --all-targets --fix --allow-dirty
```

Review the diff after `--fix`; not every clippy suggestion is appropriate.

## Tests

Run the full test suite:

```sh
cargo test --release --locked
```

During development, a debug build is faster, and a single test can be selected:

```sh
cargo test
cargo test --release --locked filters_out_of_bailiwick
```

Run tests for all targets, including integration tests and examples:

```sh
cargo test --all-targets --locked
```

## Dependency and supply-chain checks

Audit the locked dependency graph for known RustSec advisories:

```sh
cargo audit
```

`cargo audit` uses the RustSec advisory database.  To refresh it explicitly:

```sh
cargo audit --fetch
```

Check advisories, license policy, banned/duplicate crates and allowed sources:

```sh
cargo deny check
```

The policy lives in `deny.toml`.  Individual checks can be run separately:

```sh
cargo deny check advisories
cargo deny check bans
cargo deny check licenses
cargo deny check sources
```

To inspect duplicate dependency versions without the policy engine:

```sh
cargo tree --duplicates
```

## Fuzzing

The `fuzz/` crate contains libFuzzer targets for parsers that handle untrusted
input:

| Target | Input |
|--------|-------|
| `config` | TOML configuration |
| `snapshot` | postcard cache snapshots |
| `hosts` | `/etc/hosts`-style files |
| `rules` | AdGuard-style rewrite rules |
| `doh_query` | DoH `?dns=` query parameters |
| `raw_packet` | raw DNS packets through parsing, bailiwick filtering and truncation |
| `dnssec` | DNSKEY/RRSIG signature verification and DNSSEC record parsing |

List the available targets:

```sh
cargo fuzz list
```

Run a target on stable without a sanitizer:

```sh
cargo fuzz run -s none config
cargo fuzz run -s none snapshot
cargo fuzz run -s none hosts
cargo fuzz run -s none rules
cargo fuzz run -s none doh_query
cargo fuzz run -s none raw_packet
cargo fuzz run -s none dnssec
```

For coverage-guided fuzzing with AddressSanitizer, use a nightly toolchain and
omit `-s none`:

```sh
rustup toolchain install nightly
cargo +nightly fuzz run config
```

Stop a run with `Ctrl-C`.  libFuzzer writes new inputs to
`fuzz/corpus/<target>/` and crash reproducers to `fuzz/artifacts/<target>/`.
Both directories are ignored by git.  A crash artifact can be replayed with:

```sh
cargo fuzz run -s none config fuzz/artifacts/config/crash-<hash>
```

Minimize a crashing input before filing a bug:

```sh
cargo fuzz tmin -s none config fuzz/artifacts/config/crash-<hash>
```

The fuzz crate can also be type-checked without running a campaign:

```sh
cargo check --manifest-path fuzz/Cargo.toml
```

## DoQ and DoH3 stress tests

`scripts/stress-quic.sh` runs concurrent DoQ and DoH3 queries against a running
server.  It requires `kdig` for DoQ and an HTTP/3-enabled `curl` for DoH3:

```sh
# host, DoQ port, DoH3 port, requests, parallelism
scripts/stress-quic.sh 127.0.0.1 8853 8443 500 32

# With a private test certificate:
CERT=/etc/dnscacher/tls/cert.pem \
  scripts/stress-quic.sh 127.0.0.1 8853 8443 500 32
```

The script exits non-zero if any request fails.  Use a high request count and
parallelism on a staging deployment to look for stream, connection or timeout
regressions.

## Automated CI

GitHub Actions runs `.github/workflows/ci.yml` for formatting, clippy, tests,
`cargo audit` (both `Cargo.lock` and `fuzz/Cargo.lock`), `cargo deny check`,
fuzz target type-checking and an `aarch64-unknown-linux-musl` compile check.
GitLab CI uses `.gitlab-ci.yml` for the same checks.  The tag-triggered release
workflow runs the same tests and refuses to publish when the tag name does not
match the version in `Cargo.toml`; it is documented in [release.md](release.md).

## Full pre-commit / CI check

This is the sequence used before publishing changes:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --release --locked
cargo audit
cargo audit --file fuzz/Cargo.lock
cargo deny check
cargo check --manifest-path fuzz/Cargo.toml --locked
rustup target add aarch64-unknown-linux-musl
cargo check --locked --target aarch64-unknown-linux-musl
```

For a release build, also run:

```sh
cargo build --release --locked
```

The static musl build and distro packaging commands are documented in
[build.md](build.md) and [distros.md](distros.md).
