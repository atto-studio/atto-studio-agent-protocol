# Additive notes — 2026-12-20

## What was added

- `tests/additive_contracts.rs` — 10 new integration tests exercising only
  the public API, covering cases not asserted by `tests/agent_protocol.rs`:
  - Version negotiation accepting an older minor within the same major and
    rejecting newer minors, other majors, and lower majors.
  - `AgentSessionId` length boundaries (64 accepted, 65 rejected), character
    rules, `FromStr`/`TryFrom`/`Display`, and serde rejection of invalid ids.
  - `CapabilityGrant` at exactly `MAX_CAPABILITIES`, root/program/host length
    boundaries, backslash traversal, and narrowing to the empty grant.
  - `TransportCredential` and `SharedSecretAuth` length boundaries
    (15/16/256/257), principal validation, and session-id-as-credential
    precedence even when the session id equals the secret.
  - Frame field bounds: cancel reason at `MAX_REASON_BYTES`, `MessageDelta`
    at 65,536/65,537 bytes, `ToolCall` id/name bounds, `Error` code/message
    bounds, and newer-minor rejection in frame and `Hello`.
  - Transcript limits: exactly `MAX_TRANSCRIPT_EVENTS` accepted, one more
    rejected, and empty transcripts rejected.
  - Decode boundaries: exactly `MAX_MESSAGE_BYTES` is malformed rather than
    too large, newline-less frames decode, and unknown fields are denied.
  - `ReplayGuard` rejecting sequence 0 and preserving `last_seq` after
    rejected events.
  - Mock adapter edge cases (non-`Hello` handshake, cancel before handshake,
    idempotent cancel) and harness-client rejection of escalating,
    wrong-session, and non-ack adapters.
  - Stable error codes for every `AgentProtocolError` variant.

No existing file was modified and no dependency was added.

## Atto fixture

Skipped. This crate has no `.atto` fixtures (its fixtures are JSON protocol
frames under `fixtures/`), and the protocol crate does not parse Atto source.
Adding an `.atto` file here would be inert and misleading, so none was added.

## Remaining gaps

- Windows builds/tests are **NOT_EXECUTED** (no Windows runner configured);
  only Linux CI and local macOS execution have been observed.
- Licensing is **pending**: no `LICENSE` file exists and public visibility is
  not a license grant.
- The crate is `publish = false`; nothing is published.
- Transport authentication is left to the caller and no live external agent
  interoperability run has been performed; there is no network transport.

## Future work

1. Add a live (mock-server) transport test that exercises `authenticate`
   over a real socket boundary, keeping session ids and credentials separate.
2. Add property-style round-trip tests for `Frame` encode/decode across all
   `Message` variants, including boundary-sized payloads.
3. Decide and record a license, then revisit `publish = false` only after
   the transport and versioning contracts are frozen.
