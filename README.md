# atto-studio-agent-protocol

External agent interoperability for [Atto Studio](https://github.com/atto-studio), a native Rust desktop IDE and model-independent agent harness.

## Status

Design and bootstrap phase. All capabilities are planned; no implementation, production release or passing CI is claimed.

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
