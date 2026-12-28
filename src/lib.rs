//! External agent interoperability protocol for [Atto Studio](https://github.com/atto-studio).
//!
//! This crate defines framed messages, capability negotiation, cancellation and
//! transcript exchange with external coding agents. It is intentionally separate
//! from the internal `atto-studio-protocol` crate.
//!
//! Security rules: transport authentication is independent of session
//! identifiers, capabilities can only be narrowed, events must be strictly
//! sequenced, and every frame is bounded before parsing.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Hard upper bound for one encoded frame (1 MiB).
pub const MAX_MESSAGE_BYTES: usize = 1_048_576;
/// Maximum number of capabilities in one grant.
pub const MAX_CAPABILITIES: usize = 64;
/// Maximum number of events in one transcript.
pub const MAX_TRANSCRIPT_EVENTS: usize = 4096;
/// Maximum length of a cancellation reason.
pub const MAX_REASON_BYTES: usize = 512;

/// Protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProtocolVersion {
    /// Breaking-change component.
    pub major: u16,
    /// Compatible component.
    pub minor: u16,
}

impl ProtocolVersion {
    /// Version implemented by this crate.
    pub const CURRENT: Self = Self { major: 1, minor: 0 };

    /// Construct a version.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Negotiate a peer version. Same major and no newer minor is accepted.
    pub fn negotiate(self, peer: Self) -> Result<Self, AgentProtocolError> {
        if peer.major != self.major || peer.minor > self.minor {
            return Err(AgentProtocolError::UnsupportedVersion { local: self, peer });
        }
        Ok(peer)
    }
}

impl Default for ProtocolVersion {
    fn default() -> Self {
        Self::CURRENT
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Structured protocol errors with stable codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentProtocolError {
    /// Malformed frame or payload.
    MalformedMessage,
    /// Frame exceeded [`MAX_MESSAGE_BYTES`].
    MessageTooLarge {
        /// Limit.
        limit: usize,
        /// Observed size.
        actual: usize,
    },
    /// Unsupported protocol version.
    UnsupportedVersion {
        /// Local version.
        local: ProtocolVersion,
        /// Peer version.
        peer: ProtocolVersion,
    },
    /// Invalid session identifier.
    InvalidSessionId,
    /// Invalid capability target.
    InvalidCapability,
    /// Too many capabilities.
    CapabilityLimit,
    /// A requested capability is not held by the parent grant.
    CapabilityEscalation,
    /// Event sequence is not the expected successor.
    ReplayedEvent {
        /// Expected sequence.
        expected: u64,
        /// Observed sequence.
        actual: u64,
    },
    /// Event belongs to a different session.
    WrongSession,
    /// Transcript is too large.
    TranscriptLimit,
    /// A credential was missing.
    MissingCredential,
    /// A credential did not verify.
    InvalidCredential,
    /// A session identifier was supplied where a transport credential is required.
    SessionIdAsCredential,
    /// The adapter has no more events.
    StreamEnded,
    /// Cancellation reason is too long.
    ReasonTooLong,
}

impl AgentProtocolError {
    /// Stable snake_case error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MalformedMessage => "malformed_message",
            Self::MessageTooLarge { .. } => "message_too_large",
            Self::UnsupportedVersion { .. } => "unsupported_version",
            Self::InvalidSessionId => "invalid_session_id",
            Self::InvalidCapability => "invalid_capability",
            Self::CapabilityLimit => "capability_limit",
            Self::CapabilityEscalation => "capability_escalation",
            Self::ReplayedEvent { .. } => "replayed_event",
            Self::WrongSession => "wrong_session",
            Self::TranscriptLimit => "transcript_limit",
            Self::MissingCredential => "missing_credential",
            Self::InvalidCredential => "invalid_credential",
            Self::SessionIdAsCredential => "session_id_as_credential",
            Self::StreamEnded => "stream_ended",
            Self::ReasonTooLong => "reason_too_long",
        }
    }
}

impl fmt::Display for AgentProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedMessage => f.write_str("malformed agent protocol message"),
            Self::MessageTooLarge { limit, actual } => {
                write!(f, "message too large: {actual} > {limit} bytes")
            }
            Self::UnsupportedVersion { local, peer } => {
                write!(
                    f,
                    "unsupported agent protocol version {peer} (local {local})"
                )
            }
            Self::InvalidSessionId => f.write_str("invalid agent session identifier"),
            Self::InvalidCapability => f.write_str("invalid capability target"),
            Self::CapabilityLimit => f.write_str("capability limit reached"),
            Self::CapabilityEscalation => f.write_str("capability escalation denied"),
            Self::ReplayedEvent { expected, actual } => {
                write!(
                    f,
                    "event sequence mismatch: expected {expected}, got {actual}"
                )
            }
            Self::WrongSession => f.write_str("event belongs to a different session"),
            Self::TranscriptLimit => f.write_str("transcript event limit reached"),
            Self::MissingCredential => f.write_str("missing transport credential"),
            Self::InvalidCredential => f.write_str("invalid transport credential"),
            Self::SessionIdAsCredential => {
                f.write_str("session identifiers are not transport credentials")
            }
            Self::StreamEnded => f.write_str("event stream ended"),
            Self::ReasonTooLong => f.write_str("cancellation reason too long"),
        }
    }
}

impl std::error::Error for AgentProtocolError {}

fn valid_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value.chars().any(char::is_control)
        && !value.contains('\0')
}

/// Validated external agent session identifier (1..=64 safe ASCII characters).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AgentSessionId(String);

impl AgentSessionId {
    /// Validate and construct a session identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, AgentProtocolError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(AgentProtocolError::InvalidSessionId);
        }
        Ok(Self(value))
    }

    /// Borrow as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AgentSessionId {
    type Error = AgentProtocolError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<AgentSessionId> for String {
    fn from(value: AgentSessionId) -> Self {
        value.0
    }
}

impl fmt::Display for AgentSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A capability that an external agent may be granted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Capability {
    /// Read access below a workspace-relative root.
    FsRead {
        /// Root path (no traversal components).
        root: String,
    },
    /// Write access below a workspace-relative root.
    FsWrite {
        /// Root path (no traversal components).
        root: String,
    },
    /// Execute an allowlisted program.
    Exec {
        /// Program name or absolute path.
        program: String,
    },
    /// Network access to one host.
    Net {
        /// Host name.
        host: String,
    },
    /// Permission to delegate a subset of capabilities.
    Delegate,
}

impl Capability {
    fn validate(&self) -> Result<(), AgentProtocolError> {
        match self {
            Self::FsRead { root } | Self::FsWrite { root } => {
                if !valid_token(root, 512)
                    || root.starts_with('/')
                    || root.split(['/', '\\']).any(|part| part == "..")
                {
                    return Err(AgentProtocolError::InvalidCapability);
                }
            }
            Self::Exec { program } => {
                if !valid_token(program, 512) || program.contains("..") {
                    return Err(AgentProtocolError::InvalidCapability);
                }
            }
            Self::Net { host } => {
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                {
                    return Err(AgentProtocolError::InvalidCapability);
                }
            }
            Self::Delegate => {}
        }
        Ok(())
    }
}

/// A set of capabilities held by one principal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Capability>", into = "Vec<Capability>")]
pub struct CapabilityGrant {
    capabilities: Vec<Capability>,
}

impl TryFrom<Vec<Capability>> for CapabilityGrant {
    type Error = AgentProtocolError;

    fn try_from(capabilities: Vec<Capability>) -> Result<Self, Self::Error> {
        Self::new(capabilities)
    }
}

impl From<CapabilityGrant> for Vec<Capability> {
    fn from(grant: CapabilityGrant) -> Self {
        grant.capabilities
    }
}

impl CapabilityGrant {
    /// Build a grant, rejecting invalid or duplicate capabilities.
    pub fn new(capabilities: Vec<Capability>) -> Result<Self, AgentProtocolError> {
        if capabilities.len() > MAX_CAPABILITIES {
            return Err(AgentProtocolError::CapabilityLimit);
        }
        for capability in &capabilities {
            capability.validate()?;
        }
        let mut seen = Vec::new();
        for capability in &capabilities {
            if seen.contains(capability) {
                return Err(AgentProtocolError::InvalidCapability);
            }
            seen.push(capability.clone());
        }
        Ok(Self { capabilities })
    }

    /// Capabilities in declaration order.
    #[must_use]
    pub fn capabilities(&self) -> &[Capability] {
        &self.capabilities
    }

    /// Whether this grant contains `capability`.
    #[must_use]
    pub fn contains(&self, capability: &Capability) -> bool {
        self.capabilities.contains(capability)
    }

    /// Whether every capability in `other` is contained here.
    #[must_use]
    pub fn contains_all(&self, other: &Self) -> bool {
        other
            .capabilities
            .iter()
            .all(|capability| self.contains(capability))
    }

    /// Narrow this grant to `requested`.
    ///
    /// The result never contains more than the parent: any requested capability
    /// outside the parent fails the whole request.
    pub fn narrow(&self, requested: &Self) -> Result<Self, AgentProtocolError> {
        if !self.contains_all(requested) {
            return Err(AgentProtocolError::CapabilityEscalation);
        }
        Ok(requested.clone())
    }
}

/// Opaque transport credential. Debug output is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct TransportCredential(Vec<u8>);

impl TransportCredential {
    /// Construct from 16..=256 bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, AgentProtocolError> {
        let bytes = bytes.into();
        if !(16..=256).contains(&bytes.len()) {
            return Err(AgentProtocolError::InvalidCredential);
        }
        Ok(Self(bytes))
    }

    /// Explicitly borrow the secret bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for TransportCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransportCredential([REDACTED])")
    }
}

/// Authenticated principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Stable principal name.
    pub name: String,
}

/// Verifies transport credentials independently of session identifiers.
pub trait TransportAuth {
    /// Verify `credential`, returning the authenticated principal.
    fn verify(&self, credential: &TransportCredential) -> Result<Principal, AgentProtocolError>;
}

/// Shared-secret authenticator using SHA-256 and constant-time comparison.
pub struct SharedSecretAuth {
    digest: [u8; 32],
    principal: String,
}

impl SharedSecretAuth {
    /// Create an authenticator from a 16..=256 byte shared secret.
    pub fn new(secret: &[u8], principal: impl Into<String>) -> Result<Self, AgentProtocolError> {
        if !(16..=256).contains(&secret.len()) {
            return Err(AgentProtocolError::InvalidCredential);
        }
        let principal = principal.into();
        if !valid_token(&principal, 128) {
            return Err(AgentProtocolError::InvalidCredential);
        }
        let digest: [u8; 32] = Sha256::digest(secret).into();
        Ok(Self { digest, principal })
    }
}

impl TransportAuth for SharedSecretAuth {
    fn verify(&self, credential: &TransportCredential) -> Result<Principal, AgentProtocolError> {
        let digest: [u8; 32] = Sha256::digest(credential.expose()).into();
        let mut diff = 0u8;
        for (a, b) in digest.iter().zip(self.digest.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(Principal {
                name: self.principal.clone(),
            })
        } else {
            Err(AgentProtocolError::InvalidCredential)
        }
    }
}

/// Authenticate a frame. Session identifiers are never accepted as credentials.
pub fn authenticate(
    auth: &dyn TransportAuth,
    credential: Option<&TransportCredential>,
    session_id: &AgentSessionId,
) -> Result<Principal, AgentProtocolError> {
    let credential = credential.ok_or(AgentProtocolError::MissingCredential)?;
    if credential.expose() == session_id.as_str().as_bytes() {
        return Err(AgentProtocolError::SessionIdAsCredential);
    }
    auth.verify(credential)
}

/// Session event kinds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionEventKind {
    /// Incremental assistant text.
    MessageDelta {
        /// Text delta (bounded).
        text: String,
    },
    /// A tool call requested by the agent.
    ToolCall {
        /// Call identifier.
        id: String,
        /// Tool name.
        name: String,
    },
    /// A tool result returned to the agent.
    ToolResult {
        /// Call identifier.
        id: String,
        /// Whether the tool succeeded.
        ok: bool,
    },
    /// A turn completed.
    TurnCompleted,
    /// The session was cancelled.
    Cancelled,
    /// A structured error.
    Error {
        /// Stable error code.
        code: String,
    },
}

/// A sequenced session event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEvent {
    /// Strictly increasing sequence number, starting at 1.
    pub seq: u64,
    /// Owning session.
    pub session_id: AgentSessionId,
    /// Event payload.
    pub kind: SessionEventKind,
}

impl SessionEvent {
    fn validate(&self) -> Result<(), AgentProtocolError> {
        if let SessionEventKind::MessageDelta { text } = &self.kind {
            if text.len() > 65_536 {
                return Err(AgentProtocolError::MalformedMessage);
            }
        }
        if let SessionEventKind::ToolCall { id, name } = &self.kind {
            if !valid_token(id, 128) || !valid_token(name, 128) {
                return Err(AgentProtocolError::MalformedMessage);
            }
        }
        Ok(())
    }
}

/// Replay guard enforcing strictly increasing event sequences.
#[derive(Debug)]
pub struct ReplayGuard {
    session_id: AgentSessionId,
    last_seq: u64,
}

impl ReplayGuard {
    /// Create a guard for a session; the first accepted sequence is 1.
    #[must_use]
    pub fn new(session_id: AgentSessionId) -> Self {
        Self {
            session_id,
            last_seq: 0,
        }
    }

    /// Observe an event, rejecting wrong sessions and replayed/out-of-order events.
    pub fn observe(&mut self, event: &SessionEvent) -> Result<(), AgentProtocolError> {
        if event.session_id != self.session_id {
            return Err(AgentProtocolError::WrongSession);
        }
        event.validate()?;
        let expected = self
            .last_seq
            .checked_add(1)
            .ok_or(AgentProtocolError::ReplayedEvent {
                expected: u64::MAX,
                actual: event.seq,
            })?;
        if event.seq != expected {
            return Err(AgentProtocolError::ReplayedEvent {
                expected,
                actual: event.seq,
            });
        }
        self.last_seq = event.seq;
        Ok(())
    }

    /// Last accepted sequence number.
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }
}

/// Messages exchanged with an external agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    /// Harness hello with requested capabilities.
    Hello {
        /// Requested protocol version.
        version: ProtocolVersion,
        /// Requested capabilities.
        capabilities: CapabilityGrant,
    },
    /// Agent acknowledgement with the granted subset.
    HelloAck {
        /// Negotiated version.
        version: ProtocolVersion,
        /// Granted capabilities (never a superset of the request).
        granted: CapabilityGrant,
    },
    /// A session event.
    Event(SessionEvent),
    /// Cancel a session.
    Cancel {
        /// Short reason.
        reason: String,
    },
    /// Cancellation acknowledged.
    CancelAck,
    /// A transcript of events.
    Transcript {
        /// Events in sequence order.
        events: Vec<SessionEvent>,
    },
    /// Structured error.
    Error {
        /// Stable error code.
        code: String,
        /// Short message.
        message: String,
    },
}

/// Versioned frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    /// Protocol version.
    pub version: ProtocolVersion,
    /// Message payload.
    pub message: Message,
}

impl Frame {
    /// Construct at the current version.
    #[must_use]
    pub fn new(message: Message) -> Self {
        Self {
            version: ProtocolVersion::CURRENT,
            message,
        }
    }

    /// Validate version, sizes and transcript sequences.
    pub fn validate(&self) -> Result<(), AgentProtocolError> {
        ProtocolVersion::CURRENT.negotiate(self.version)?;
        match &self.message {
            Message::Hello {
                version,
                capabilities,
            } => {
                ProtocolVersion::CURRENT.negotiate(*version)?;
                if capabilities.capabilities().len() > MAX_CAPABILITIES {
                    return Err(AgentProtocolError::CapabilityLimit);
                }
            }
            Message::HelloAck { version, granted } => {
                ProtocolVersion::CURRENT.negotiate(*version)?;
                if granted.capabilities().len() > MAX_CAPABILITIES {
                    return Err(AgentProtocolError::CapabilityLimit);
                }
            }
            Message::Event(event) => event.validate()?,
            Message::Cancel { reason } => {
                if reason.len() > MAX_REASON_BYTES {
                    return Err(AgentProtocolError::ReasonTooLong);
                }
            }
            Message::Transcript { events } => {
                if events.len() > MAX_TRANSCRIPT_EVENTS {
                    return Err(AgentProtocolError::TranscriptLimit);
                }
                let mut guard = ReplayGuard::new(
                    events
                        .first()
                        .map(|event| event.session_id.clone())
                        .ok_or(AgentProtocolError::MalformedMessage)?,
                );
                for event in events {
                    guard.observe(event)?;
                }
            }
            Message::Error { code, message } => {
                if !valid_token(code, 64) || message.len() > 1024 {
                    return Err(AgentProtocolError::MalformedMessage);
                }
            }
            Message::CancelAck => {}
        }
        Ok(())
    }

    /// Encode a newline-terminated frame.
    pub fn encode(&self) -> Result<Vec<u8>, AgentProtocolError> {
        self.validate()?;
        let mut bytes =
            serde_json::to_vec(self).map_err(|_| AgentProtocolError::MalformedMessage)?;
        if bytes.len() + 1 > MAX_MESSAGE_BYTES {
            return Err(AgentProtocolError::MessageTooLarge {
                limit: MAX_MESSAGE_BYTES,
                actual: bytes.len() + 1,
            });
        }
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Decode one newline-terminated frame, rejecting oversized input first.
    pub fn decode(bytes: &[u8]) -> Result<Self, AgentProtocolError> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(AgentProtocolError::MessageTooLarge {
                limit: MAX_MESSAGE_BYTES,
                actual: bytes.len(),
            });
        }
        let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        let frame: Self =
            serde_json::from_slice(trimmed).map_err(|_| AgentProtocolError::MalformedMessage)?;
        frame.validate()?;
        Ok(frame)
    }
}

/// Adapter implemented by external agent transports.
pub trait AgentAdapter {
    /// Negotiate capabilities. The adapter may grant a subset of the request.
    fn handshake(&mut self, hello: &Message) -> Result<Message, AgentProtocolError>;

    /// Pull the next event, if any.
    fn next_event(&mut self) -> Option<SessionEvent>;

    /// Cancel the session.
    fn cancel(&mut self, reason: &str) -> Result<Message, AgentProtocolError>;
}

/// Deterministic mock external agent used by tests and local integration fixtures.
pub struct MockExternalAgent {
    session_id: AgentSessionId,
    supported: CapabilityGrant,
    scripted: Vec<SessionEventKind>,
    cursor: usize,
    next_seq: u64,
    cancelled: bool,
    handshaken: bool,
}

impl MockExternalAgent {
    /// Create a mock agent with the capabilities it can support and a scripted event list.
    pub fn new(
        session_id: AgentSessionId,
        supported: CapabilityGrant,
        scripted: Vec<SessionEventKind>,
    ) -> Self {
        Self {
            session_id,
            supported,
            scripted,
            cursor: 0,
            next_seq: 1,
            cancelled: false,
            handshaken: false,
        }
    }

    fn event(&mut self, kind: SessionEventKind) -> SessionEvent {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        SessionEvent {
            seq,
            session_id: self.session_id.clone(),
            kind,
        }
    }
}

impl AgentAdapter for MockExternalAgent {
    fn handshake(&mut self, hello: &Message) -> Result<Message, AgentProtocolError> {
        let Message::Hello {
            version,
            capabilities,
        } = hello
        else {
            return Err(AgentProtocolError::MalformedMessage);
        };
        let version = ProtocolVersion::CURRENT.negotiate(*version)?;
        // Requested capabilities outside the supported set are not an error;
        // they are simply not granted. The agent never invents capabilities.
        let granted = self
            .supported
            .narrow(&CapabilityGrant::new(
                capabilities
                    .capabilities()
                    .iter()
                    .filter(|capability| self.supported.contains(capability))
                    .cloned()
                    .collect(),
            )?)
            .map_err(|_| AgentProtocolError::CapabilityEscalation)?;
        self.handshaken = true;
        Ok(Message::HelloAck { version, granted })
    }

    fn next_event(&mut self) -> Option<SessionEvent> {
        if self.cancelled || !self.handshaken {
            return None;
        }
        let kind = self.scripted.get(self.cursor)?.clone();
        self.cursor += 1;
        Some(self.event(kind))
    }

    fn cancel(&mut self, reason: &str) -> Result<Message, AgentProtocolError> {
        if reason.len() > MAX_REASON_BYTES {
            return Err(AgentProtocolError::ReasonTooLong);
        }
        if !self.cancelled {
            self.cancelled = true;
            self.event(SessionEventKind::Cancelled);
        }
        Ok(Message::CancelAck)
    }
}

/// Minimal harness-side client used to prove transcript exchange and non-expansion.
pub struct MockHarnessClient {
    session_id: AgentSessionId,
    requested: CapabilityGrant,
    last_seq: u64,
    transcript: Vec<SessionEvent>,
}

impl MockHarnessClient {
    /// Create a client with requested capabilities.
    pub fn new(session_id: AgentSessionId, requested: CapabilityGrant) -> Self {
        Self {
            session_id,
            requested,
            last_seq: 0,
            transcript: Vec::new(),
        }
    }

    /// Perform the handshake and collect the agent's scripted transcript.
    pub fn run(
        &mut self,
        adapter: &mut dyn AgentAdapter,
    ) -> Result<(CapabilityGrant, Vec<SessionEvent>), AgentProtocolError> {
        let hello = Message::Hello {
            version: ProtocolVersion::CURRENT,
            capabilities: self.requested.clone(),
        };
        let ack = adapter.handshake(&hello)?;
        let Message::HelloAck { granted, .. } = ack else {
            return Err(AgentProtocolError::MalformedMessage);
        };
        if !self.requested.contains_all(&granted) {
            return Err(AgentProtocolError::CapabilityEscalation);
        }
        while let Some(event) = adapter.next_event() {
            if event.session_id != self.session_id {
                return Err(AgentProtocolError::WrongSession);
            }
            if event.seq != self.last_seq + 1 {
                return Err(AgentProtocolError::ReplayedEvent {
                    expected: self.last_seq + 1,
                    actual: event.seq,
                });
            }
            self.last_seq = event.seq;
            self.transcript.push(event);
        }
        Ok((granted, self.transcript.clone()))
    }

    /// Cancellation is forwarded and acknowledged.
    pub fn cancel(
        &mut self,
        adapter: &mut dyn AgentAdapter,
        reason: &str,
    ) -> Result<(), AgentProtocolError> {
        match adapter.cancel(reason)? {
            Message::CancelAck => Ok(()),
            _ => Err(AgentProtocolError::MalformedMessage),
        }
    }
}
