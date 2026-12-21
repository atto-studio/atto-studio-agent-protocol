# atto-studio-agent-protocol

External agent interoperability for [Atto Studio](https://github.com/atto-studio), a native Rust desktop IDE and model-independent agent harness.

## Status

> Status: local hardened scaffold of the external agent interoperability protocol, verified with fixtures and framing tests. Nothing is published; Linux CI passed on GitHub Actions; Windows and other non-host platforms are NOT_EXECUTED.

## Implementation status

- Bounded framed messages (1 MiB maximum), strict event sequencing, capability negotiation that can only narrow grants, and cancellation.
- Transcript exchange with SHA-256 integrity checks and fail-closed parsing of malformed or out-of-sequence input.
- Fixtures `fixtures/hello.json` and `fixtures/transcript.json` exercised by tests.

## Build and test

Use a current stable Rust toolchain (verified with rustc/cargo 1.98.0):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

## Verification record

- Date: 2026-12-20
- Platform: macOS 26.6.2 arm64 (Apple Silicon)
- Toolchain: rustc 1.98.0 (88d9e12ae 2026-08-18), cargo 1.98.0 (797e8a9bc 2026-08-05)
- Implementation revision: `8bf62cc724b021796452805258688fee479da55d` (this README status update is the following documentation-only commit)
- Source audit: no `LICENSE` file added (licensing pending); `#![forbid(unsafe_code)]`; crate lints deny `clippy::all` and `missing_docs`; shell-interpolation greps clean; `src` has no `unwrap`/`expect` (test code uses `expect` only in tests).
- Evidence labels: `VERIFIED` = command executed locally with the stated outcome; `FAILED` = executed and failed (none at final verification); `NOT_EXECUTED` = not run or not available.

| Check | Outcome |
| --- | --- |
| Formatting: `cargo fmt --all -- --check` | VERIFIED (pass) |
| Lints: `cargo clippy --all-targets --all-features -- -D warnings` | VERIFIED (pass) |
| Tests: `cargo test --all-targets --all-features` | VERIFIED (16 passed, 0 failed) |
| GitHub Actions CI on `ubuntu-latest` | VERIFIED (run 50699864696 passed for revision `1f96fb86a354cd379fa45b8f168d6b24baf9cbc0`) |
| Windows builds/tests | NOT_EXECUTED (no Windows runner configured) |

## Known limitations and non-claims

- Transport authentication is left to the caller and no live external agent interoperability run has been performed.
- No network server/client transport is included in this crate.
- Linux CI passed on GitHub Actions; Windows and other non-host platforms are NOT_EXECUTED.


## Scope

- Session and event schemas
- capability negotiation
- cancellation
- external coding agent adapters

## Security and correctness requirements

Authenticate transport independently of session identifiers; bound messages and negotiate versions; external agents cannot expand grants.

## Qualification criteria

Test incompatible versions, replayed events, malformed messages and cancellation. Record exact revisions, commands and actual outcomes. Unexecuted checks remain NOT_EXECUTED.

## First implementation milestone

Exchange a transcript with a mock external agent.

## Ecosystem

- [Desktop IDE](https://github.com/atto-studio/atto-studio.rs): source files, agent chats and terminal tabs in one Rust workspace.
- [Harness](https://github.com/atto-studio/atto-harness.rs): model-independent execution.
- [Internal protocol](https://github.com/atto-studio/atto-studio-protocol.rs): versioned contracts.
- [Atto language and tooling](https://github.com/atto-lang): canonical language and developer services.

## Engineering principles

Local-first, explicit permissions, bounded resources, reproducible evidence and clear ownership boundaries. Do not duplicate desktop components or upstream compiler tooling.

## Roadmap

1. Establish documentation.
2. Define architecture, schemas and fixtures.
3. Implement and qualify the first milestone with positive and negative tests.

## Contributing

Use focused pull requests, document limitations and distinguish executed tests from planned work. Licensing remains pending; public visibility is not a license grant. Report suspected vulnerabilities privately to maintainers; a dedicated disclosure channel is pending. Never commit credentials or private source.
