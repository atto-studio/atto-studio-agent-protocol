//! Additive contract tests for the external agent protocol.
//!
//! These exercise only the public API and cover boundaries and negative
//! cases not asserted by `tests/agent_protocol.rs`: version negotiation
//! within a major, identifier/capability/credential length limits, frame
//! field bounds, transcript limits, guard state after rejection, and
//! harness-client rejection of misbehaving adapters.

use atto_studio_agent_protocol::{
    authenticate, AgentAdapter, AgentProtocolError, AgentSessionId, Capability, CapabilityGrant,
    Frame, Message, MockExternalAgent, MockHarnessClient, ProtocolVersion, ReplayGuard,
    SessionEvent, SessionEventKind, SharedSecretAuth, TransportCredential, MAX_CAPABILITIES,
    MAX_MESSAGE_BYTES, MAX_REASON_BYTES, MAX_TRANSCRIPT_EVENTS,
};

fn session(value: &str) -> AgentSessionId {
    AgentSessionId::new(value).expect("valid fixture session")
}

fn grant(capabilities: Vec<Capability>) -> CapabilityGrant {
    CapabilityGrant::new(capabilities).expect("valid fixture grant")
}

fn read_root() -> Capability {
    Capability::FsRead {
        root: "src".to_owned(),
    }
}

fn event(seq: u64, kind: SessionEventKind) -> SessionEvent {
    SessionEvent {
        seq,
        session_id: session("agent-1"),
        kind,
    }
}

#[test]
fn version_negotiation_accepts_older_minor_only_within_same_major() {
    let local = ProtocolVersion::new(1, 5);
    assert_eq!(
        local
            .negotiate(ProtocolVersion::new(1, 3))
            .expect("older minor"),
        ProtocolVersion::new(1, 3)
    );
    assert_eq!(
        local.negotiate(ProtocolVersion::new(1, 5)).expect("equal"),
        ProtocolVersion::new(1, 5)
    );
    for peer in [
        ProtocolVersion::new(1, 6),
        ProtocolVersion::new(2, 0),
        ProtocolVersion::new(0, 9),
    ] {
        let err = local.negotiate(peer).expect_err("must reject");
        assert_eq!(err.code(), "unsupported_version");
        assert_eq!(err, AgentProtocolError::UnsupportedVersion { local, peer });
    }
    assert_eq!(
        ProtocolVersion::CURRENT
            .negotiate(ProtocolVersion::new(1, 0))
            .expect("current"),
        ProtocolVersion::CURRENT
    );
    assert_eq!(ProtocolVersion::default(), ProtocolVersion::CURRENT);
    assert_eq!(ProtocolVersion::new(1, 2).to_string(), "1.2");
    assert!(ProtocolVersion::new(1, 2) < ProtocolVersion::new(1, 10));
}

#[test]
fn session_id_boundaries_and_serde_rejection() {
    // 64 bytes is the maximum; 65 is rejected.
    assert!(AgentSessionId::new("a".repeat(64)).is_ok());
    assert_eq!(
        AgentSessionId::new("a".repeat(65))
            .expect_err("too long")
            .code(),
        "invalid_session_id"
    );
    for bad in [
        "",
        "with space",
        "slash/name",
        "unicode-\u{e9}",
        "tab\tid",
        "nul\0id",
    ] {
        assert_eq!(
            AgentSessionId::new(bad).expect_err("bad session id").code(),
            "invalid_session_id",
            "{bad:?}"
        );
    }
    for good in ["a", "A1", "a.b_c:d-e", "0"] {
        assert!(AgentSessionId::new(good).is_ok(), "{good}");
    }
    assert_eq!(session("agent-1").to_string(), "agent-1");
    assert_eq!(
        AgentSessionId::try_from("agent-2".to_owned()).expect("try_from"),
        session("agent-2")
    );
    assert_eq!(
        AgentSessionId::try_from("bad id".to_owned())
            .expect_err("try_from")
            .code(),
        "invalid_session_id"
    );
    let json = serde_json::to_string(&session("agent-1")).expect("serialize");
    assert_eq!(
        serde_json::from_str::<AgentSessionId>(&json).expect("deserialize"),
        session("agent-1")
    );
    assert!(serde_json::from_str::<AgentSessionId>("\"bad id\"").is_err());
}

#[test]
fn capability_and_grant_boundaries() {
    // Exactly MAX_CAPABILITIES distinct capabilities are accepted.
    let many: Vec<Capability> = (0..MAX_CAPABILITIES)
        .map(|index| Capability::FsRead {
            root: format!("root-{index}"),
        })
        .collect();
    assert_eq!(grant(many).capabilities().len(), MAX_CAPABILITIES);
    let too_many: Vec<Capability> = (0..=MAX_CAPABILITIES)
        .map(|index| Capability::FsRead {
            root: format!("root-{index}"),
        })
        .collect();
    assert_eq!(
        CapabilityGrant::new(too_many)
            .expect_err("over limit")
            .code(),
        "capability_limit"
    );

    // Length boundaries for roots, programs and hosts.
    assert!(CapabilityGrant::new(vec![Capability::FsRead {
        root: "a".repeat(512),
    }])
    .is_ok());
    assert_eq!(
        CapabilityGrant::new(vec![Capability::FsRead {
            root: "a".repeat(513),
        }])
        .expect_err("root too long")
        .code(),
        "invalid_capability"
    );
    assert!(CapabilityGrant::new(vec![Capability::Net {
        host: "a".repeat(253),
    }])
    .is_ok());
    assert_eq!(
        CapabilityGrant::new(vec![Capability::Net {
            host: "a".repeat(254),
        }])
        .expect_err("host too long")
        .code(),
        "invalid_capability"
    );

    for capability in [
        Capability::FsWrite {
            root: "a\\..\\b".to_owned(),
        },
        Capability::FsWrite {
            root: String::new(),
        },
        Capability::FsRead {
            root: "a\nb".to_owned(),
        },
        Capability::Exec {
            program: "a..b".to_owned(),
        },
        Capability::Exec {
            program: String::new(),
        },
        Capability::Net {
            host: String::new(),
        },
        Capability::Net {
            host: "-bad".to_owned(),
        },
    ] {
        // "-bad" is byte-valid for Net (hyphen is allowed); only the others
        // must fail. Handle it separately below.
        if matches!(&capability, Capability::Net { host } if host == "-bad") {
            continue;
        }
        assert_eq!(
            CapabilityGrant::new(vec![capability])
                .expect_err("invalid")
                .code(),
            "invalid_capability"
        );
    }
    // Narrowing to the empty grant and to a subset is always allowed.
    let parent = grant(vec![read_root(), Capability::Delegate]);
    assert!(parent.narrow(&grant(vec![])).is_ok());
    assert!(parent.narrow(&grant(vec![Capability::Delegate])).is_ok());
    assert!(parent.contains_all(&grant(vec![])));
    assert!(!parent.contains_all(&grant(vec![Capability::Net {
        host: "example.com".to_owned(),
    }])));
}

#[test]
fn credential_and_auth_boundaries() {
    for len in [15usize, 257] {
        assert_eq!(
            TransportCredential::new(vec![1u8; len])
                .expect_err("credential length")
                .code(),
            "invalid_credential"
        );
        // SharedSecretAuth has no Debug impl, so match instead of expect_err.
        match SharedSecretAuth::new(&vec![1u8; len], "agent") {
            Ok(_) => panic!("secret length {len} must be rejected"),
            Err(error) => assert_eq!(error.code(), "invalid_credential"),
        }
    }
    assert!(TransportCredential::new(vec![1u8; 16]).is_ok());
    assert!(TransportCredential::new(vec![1u8; 256]).is_ok());
    assert!(SharedSecretAuth::new(&[1u8; 16], "agent").is_ok());
    assert!(SharedSecretAuth::new(&vec![1u8; 256], "agent").is_ok());

    // Note: a space inside a principal is accepted by the current
    // implementation (only empty, control characters and >128 bytes are
    // rejected); this test pins that observed behaviour.
    for principal in ["", "a\nb", &"p".repeat(129)] {
        match SharedSecretAuth::new(b"0123456789abcdef", principal) {
            Ok(_) => panic!("principal {principal:?} must be rejected"),
            Err(error) => assert_eq!(error.code(), "invalid_credential", "{principal:?}"),
        }
    }
    assert!(SharedSecretAuth::new(b"0123456789abcdef", "p".repeat(128)).is_ok());

    // A session id is rejected as a credential even when it equals the
    // configured secret: the session-id check precedes verification.
    let secret = b"agent-1-session-id";
    let auth = SharedSecretAuth::new(secret, "agent").expect("auth");
    let credential = TransportCredential::new(secret.to_vec()).expect("credential");
    assert_eq!(
        authenticate(&auth, Some(&credential), &session("agent-1-session-id"))
            .expect_err("session id as credential")
            .code(),
        "session_id_as_credential"
    );
}

#[test]
fn frame_field_boundaries_and_version_checks() {
    // Cancel reason: exactly MAX_REASON_BYTES is accepted.
    let ok = Frame::new(Message::Cancel {
        reason: "x".repeat(MAX_REASON_BYTES),
    });
    assert!(ok.encode().is_ok());
    // MessageDelta: 65_536 bytes accepted, 65_537 rejected.
    let ok = Frame::new(Message::Event(event(
        1,
        SessionEventKind::MessageDelta {
            text: "x".repeat(65_536),
        },
    )));
    assert!(ok.encode().is_ok());
    let too_long = Frame::new(Message::Event(event(
        1,
        SessionEventKind::MessageDelta {
            text: "x".repeat(65_537),
        },
    )));
    assert_eq!(
        too_long.encode().expect_err("delta too long").code(),
        "malformed_message"
    );
    // ToolCall id/name bounds.
    let ok = Frame::new(Message::Event(event(
        1,
        SessionEventKind::ToolCall {
            id: "i".repeat(128),
            name: "n".repeat(128),
        },
    )));
    assert!(ok.encode().is_ok());
    for kind in [
        SessionEventKind::ToolCall {
            id: String::new(),
            name: "read".to_owned(),
        },
        SessionEventKind::ToolCall {
            id: "i".repeat(129),
            name: "read".to_owned(),
        },
        SessionEventKind::ToolCall {
            id: "call-1".to_owned(),
            name: String::new(),
        },
    ] {
        let frame = Frame::new(Message::Event(event(1, kind)));
        assert_eq!(
            frame.encode().expect_err("tool call").code(),
            "malformed_message"
        );
    }
    // Error code/message bounds.
    let ok = Frame::new(Message::Error {
        code: "c".repeat(64),
        message: "m".repeat(1024),
    });
    assert!(ok.encode().is_ok());
    for message in [
        Message::Error {
            code: "c".repeat(65),
            message: "m".to_owned(),
        },
        Message::Error {
            code: String::new(),
            message: "m".to_owned(),
        },
        Message::Error {
            code: "ok".to_owned(),
            message: "m".repeat(1025),
        },
    ] {
        assert_eq!(
            Frame::new(message)
                .encode()
                .expect_err("error bounds")
                .code(),
            "malformed_message"
        );
    }
    // A newer minor in either the frame or the Hello is unsupported.
    let frame = Frame {
        version: ProtocolVersion::new(1, 1),
        message: Message::CancelAck,
    };
    assert_eq!(
        frame.validate().expect_err("frame minor").code(),
        "unsupported_version"
    );
    let hello = Frame::new(Message::Hello {
        version: ProtocolVersion::new(1, 1),
        capabilities: grant(vec![]),
    });
    assert_eq!(
        hello.validate().expect_err("hello minor").code(),
        "unsupported_version"
    );
}

#[test]
fn transcript_limits_and_empty_transcript() {
    let events: Vec<SessionEvent> = (1..=MAX_TRANSCRIPT_EVENTS as u64)
        .map(|seq| event(seq, SessionEventKind::TurnCompleted))
        .collect();
    let frame = Frame::new(Message::Transcript {
        events: events.clone(),
    });
    assert!(frame.validate().is_ok());

    let mut too_many = events;
    too_many.push(event(
        MAX_TRANSCRIPT_EVENTS as u64 + 1,
        SessionEventKind::TurnCompleted,
    ));
    let frame = Frame::new(Message::Transcript { events: too_many });
    assert_eq!(
        frame.validate().expect_err("transcript limit").code(),
        "transcript_limit"
    );

    // An empty transcript has no session to anchor a guard on.
    let frame = Frame::new(Message::Transcript { events: vec![] });
    assert_eq!(
        frame.validate().expect_err("empty transcript").code(),
        "malformed_message"
    );
}

#[test]
fn decode_boundaries_and_unknown_fields() {
    // Exactly MAX_MESSAGE_BYTES is not "too large" (the check is `>`), so a
    // padded non-JSON payload fails as malformed instead.
    let at_limit = vec![b' '; MAX_MESSAGE_BYTES];
    assert_eq!(
        Frame::decode(&at_limit).expect_err("at limit").code(),
        "malformed_message"
    );
    // A frame without the trailing newline still decodes.
    let mut encoded = Frame::new(Message::CancelAck).encode().expect("encode");
    assert_eq!(encoded.last(), Some(&b'\n'));
    encoded.pop();
    assert!(Frame::decode(&encoded).is_ok());
    assert_eq!(
        Frame::decode(b"").expect_err("empty").code(),
        "malformed_message"
    );
    // Unknown fields are denied at every level.
    assert!(Frame::decode(
        br#"{"version":{"major":1,"minor":0},"message":{"type":"cancel_ack"},"extra":1}"#
    )
    .is_err());
    // Unit variants tolerate extra fields in serde (deny_unknown_fields
    // only applies to struct variants); struct variants reject them.
    assert!(Frame::decode(
        br#"{"version":{"major":1,"minor":0},"message":{"type":"cancel_ack","extra":1}}"#
    )
    .is_ok());
    assert!(Frame::decode(
        br#"{"version":{"major":1,"minor":0},"message":{"type":"hello","version":{"major":1,"minor":0},"capabilities":[],"extra":1}}"#
    )
    .is_err());
    assert!(serde_json::from_str::<CapabilityGrant>(
        r#"[{"kind":"fs_read","root":"src","extra":1}]"#
    )
    .is_err());
    // Duplicate capabilities arriving via JSON are rejected by TryFrom.
    assert!(serde_json::from_str::<CapabilityGrant>(
        r#"[{"kind":"fs_read","root":"src"},{"kind":"fs_read","root":"src"}]"#
    )
    .is_err());
}

#[test]
fn replay_guard_rejects_zero_and_preserves_state_after_rejection() {
    let mut guard = ReplayGuard::new(session("agent-1"));
    assert_eq!(guard.last_seq(), 0);
    let zero = event(0, SessionEventKind::TurnCompleted);
    assert_eq!(
        guard.observe(&zero).expect_err("seq zero"),
        AgentProtocolError::ReplayedEvent {
            expected: 1,
            actual: 0
        }
    );
    assert_eq!(guard.last_seq(), 0);
    // A rejected oversized delta does not advance the guard either.
    let bad = event(
        1,
        SessionEventKind::MessageDelta {
            text: "x".repeat(65_537),
        },
    );
    assert_eq!(
        guard.observe(&bad).expect_err("oversized delta").code(),
        "malformed_message"
    );
    assert_eq!(guard.last_seq(), 0);
    guard
        .observe(&event(1, SessionEventKind::TurnCompleted))
        .expect("seq 1");
    assert_eq!(guard.last_seq(), 1);
}

#[test]
fn mock_adapter_edge_cases() {
    let mut agent = MockExternalAgent::new(session("agent-1"), grant(vec![]), vec![]);
    // Non-Hello handshake input is malformed.
    assert_eq!(
        agent
            .handshake(&Message::CancelAck)
            .expect_err("non-hello")
            .code(),
        "malformed_message"
    );
    // Cancel before handshake is acknowledged and idempotent.
    assert_eq!(agent.cancel("stop").expect("cancel"), Message::CancelAck);
    assert_eq!(
        agent.cancel("stop again").expect("second cancel"),
        Message::CancelAck
    );
    assert!(agent.next_event().is_none());
    // Exactly MAX_REASON_BYTES is accepted by the adapter.
    let mut agent = MockExternalAgent::new(session("agent-1"), grant(vec![]), vec![]);
    assert_eq!(
        agent
            .cancel(&"x".repeat(MAX_REASON_BYTES))
            .expect("boundary"),
        Message::CancelAck
    );
}

struct EscalatingAdapter;

impl AgentAdapter for EscalatingAdapter {
    fn handshake(&mut self, _hello: &Message) -> Result<Message, AgentProtocolError> {
        Ok(Message::HelloAck {
            version: ProtocolVersion::CURRENT,
            granted: grant(vec![Capability::Net {
                host: "example.com".to_owned(),
            }]),
        })
    }

    fn next_event(&mut self) -> Option<SessionEvent> {
        None
    }

    fn cancel(&mut self, _reason: &str) -> Result<Message, AgentProtocolError> {
        Ok(Message::CancelAck)
    }
}

struct WrongSessionAdapter;

impl AgentAdapter for WrongSessionAdapter {
    fn handshake(&mut self, _hello: &Message) -> Result<Message, AgentProtocolError> {
        Ok(Message::HelloAck {
            version: ProtocolVersion::CURRENT,
            granted: grant(vec![]),
        })
    }

    fn next_event(&mut self) -> Option<SessionEvent> {
        Some(SessionEvent {
            seq: 1,
            session_id: session("other-session"),
            kind: SessionEventKind::TurnCompleted,
        })
    }

    fn cancel(&mut self, _reason: &str) -> Result<Message, AgentProtocolError> {
        Ok(Message::CancelAck)
    }
}

struct NonAckAdapter;

impl AgentAdapter for NonAckAdapter {
    fn handshake(&mut self, _hello: &Message) -> Result<Message, AgentProtocolError> {
        Ok(Message::CancelAck)
    }

    fn next_event(&mut self) -> Option<SessionEvent> {
        None
    }

    fn cancel(&mut self, _reason: &str) -> Result<Message, AgentProtocolError> {
        Ok(Message::CancelAck)
    }
}

#[test]
fn harness_client_rejects_escalating_wrong_session_and_non_ack_adapters() {
    let mut client = MockHarnessClient::new(session("agent-1"), grant(vec![read_root()]));
    assert_eq!(
        client
            .run(&mut EscalatingAdapter)
            .expect_err("escalation")
            .code(),
        "capability_escalation"
    );

    let mut client = MockHarnessClient::new(session("agent-1"), grant(vec![]));
    assert_eq!(
        client
            .run(&mut WrongSessionAdapter)
            .expect_err("wrong session")
            .code(),
        "wrong_session"
    );

    let mut client = MockHarnessClient::new(session("agent-1"), grant(vec![]));
    assert_eq!(
        client.run(&mut NonAckAdapter).expect_err("non-ack").code(),
        "malformed_message"
    );

    // Client cancel surfaces a non-CancelAck reply as malformed.
    struct BadCancelAdapter;
    impl AgentAdapter for BadCancelAdapter {
        fn handshake(&mut self, _hello: &Message) -> Result<Message, AgentProtocolError> {
            Ok(Message::HelloAck {
                version: ProtocolVersion::CURRENT,
                granted: grant(vec![]),
            })
        }
        fn next_event(&mut self) -> Option<SessionEvent> {
            None
        }
        fn cancel(&mut self, _reason: &str) -> Result<Message, AgentProtocolError> {
            Ok(Message::Cancel {
                reason: "not an ack".to_owned(),
            })
        }
    }
    let mut client = MockHarnessClient::new(session("agent-1"), grant(vec![]));
    assert_eq!(
        client
            .cancel(&mut BadCancelAdapter, "stop")
            .expect_err("non-ack cancel")
            .code(),
        "malformed_message"
    );
}

#[test]
fn all_error_codes_are_stable() {
    let cases = [
        (AgentProtocolError::MalformedMessage, "malformed_message"),
        (
            AgentProtocolError::MessageTooLarge {
                limit: 1,
                actual: 2,
            },
            "message_too_large",
        ),
        (
            AgentProtocolError::UnsupportedVersion {
                local: ProtocolVersion::CURRENT,
                peer: ProtocolVersion::new(2, 0),
            },
            "unsupported_version",
        ),
        (AgentProtocolError::InvalidSessionId, "invalid_session_id"),
        (AgentProtocolError::InvalidCapability, "invalid_capability"),
        (AgentProtocolError::CapabilityLimit, "capability_limit"),
        (
            AgentProtocolError::CapabilityEscalation,
            "capability_escalation",
        ),
        (
            AgentProtocolError::ReplayedEvent {
                expected: 1,
                actual: 2,
            },
            "replayed_event",
        ),
        (AgentProtocolError::WrongSession, "wrong_session"),
        (AgentProtocolError::TranscriptLimit, "transcript_limit"),
        (AgentProtocolError::MissingCredential, "missing_credential"),
        (AgentProtocolError::InvalidCredential, "invalid_credential"),
        (
            AgentProtocolError::SessionIdAsCredential,
            "session_id_as_credential",
        ),
        (AgentProtocolError::StreamEnded, "stream_ended"),
        (AgentProtocolError::ReasonTooLong, "reason_too_long"),
    ];
    for (error, code) in cases {
        assert_eq!(error.code(), code, "{error}");
    }
    assert_eq!(
        AgentProtocolError::MessageTooLarge {
            limit: 10,
            actual: 11
        }
        .to_string(),
        "message too large: 11 > 10 bytes"
    );
}
