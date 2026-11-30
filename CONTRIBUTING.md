# Contributing

Contributions to code, tests, research, performance, and documentation are welcome.

## Workflow

1. Find or open an issue. `good first issue` marks approachable work.
2. Branch from `main`: `feat/`, `fix/`, `perf/`, `refactor/`, `research/`, `docs/`, or `test/`.
3. Make one focused change, with tests and documentation.
4. Commit using [Conventional Commits](https://www.conventionalcommits.org).
5. Open a pull request. It needs passing CI and an independent review, and is
   squash-merged. [Governance](GOVERNANCE.md) describes the administrator exception.

## Checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features      # or cargo nextest run
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny check                           # needs cargo-deny
cargo +nightly fuzz run decode             # needs cargo-fuzz; also: analyze
cargo bench -p denk-capture
```

## Rules

- Never commit captures, credentials, personal data, game files, or decompiled
  code. Build fixtures synthetically in code, as the existing tests do.
- Do not submit work that bypasses DRM, authentication, encryption, or access controls.
- Label research statements as observed, reported, or assumed.
- Performance claims need a reproducible benchmark.
- Parser changes need tests for malformed input and a fuzz run.
- `unsafe` is forbidden workspace-wide. Changing that needs an ADR.
- A new dependency needs a justification in the pull request.
- Contributions are licensed under Apache-2.0.
