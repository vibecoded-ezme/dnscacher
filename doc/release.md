# Reproducible and signed releases

[Back to README](../README.md)

The `Release` GitHub workflow (`.github/workflows/release.yml`) runs when a
`v*` tag is pushed.  Before building, it checks that the tag matches the version
in `Cargo.toml` and runs formatting, linting, tests and the fuzz type-check.  It
then builds a static `x86_64-unknown-linux-musl` binary and publishes a
reproducible archive, checksums, GitHub build provenance and Sigstore signatures.

## What makes the archive reproducible

- The build uses `--release --locked` with the committed `Cargo.lock`.
- `SOURCE_DATE_EPOCH` is set from the tagged commit timestamp.
- The tarball is created with sorted entries, a fixed mtime, numeric root
  ownership and `gzip -9n`, so metadata does not vary between runs.

Rebuilding the same tag on the same toolchain should produce the same
`SHA256SUMS` entry.

## Verifying a release

Check the archive checksum:

```sh
sha256sum -c SHA256SUMS
```

Verify the Sigstore signature with `cosign` (keyless, GitHub Actions OIDC):

```sh
cosign verify-blob \
  --bundle dnscacher-<version>-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity-regexp 'https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  dnscacher-<version>-x86_64-unknown-linux-musl.tar.gz
```

Verify the checksum signature the same way against
`SHA256SUMS.sigstore.json`, then verify the GitHub attestation:

```sh
gh attestation verify dnscacher-<version>-x86_64-unknown-linux-musl.tar.gz \
  --repo <owner>/<repo>
```

## Local release build

The workflow is the supported release path.  For a local build that mirrors
it, set `SOURCE_DATE_EPOCH` and use the commands in
[build.md](build.md#static-musl-build), then package the binary with the same
`tar` and `gzip` flags shown above.
