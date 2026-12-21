//! Integration tests for the external agent protocol.

use atto_studio_agent_protocol::{
    authenticate, AgentAdapter, AgentProtocolError, AgentSessionId, Capability, CapabilityGrant,
    Frame, Message, MockExternalAgent, MockHarnessClient, ProtocolVersion, ReplayGuard,
    SessionEvent, SessionEventKind, SharedSecretAuth, TransportCredential, MAX_MESSAGE_BYTES,
};

fn session(value: &str) -> AgentSessionId {
    AgentSessionId::new(value).expect("valid fixture session")
}

fn grant(capabilities: Vec<Capability>) -> CapabilityGrant {
    CapabilityGrant::new(capabilities).expect("valid fixture grant")
}

fn read_root() -> Capability {
    Capability::FsRead { root: "src".into() }
}

fn net_host() -> Capability {
    Capability::Net {
        host: "example.com".into(),
    }
}

fn scripted() -> Vec<SessionEventKind> {
    vec![
        SessionEventKind::MessageDelta {
            text: "working".into(),
        },
        SessionEventKind::ToolCall {
            id: "call-1".into(),
            name: "read_file".into(),
        },
        SessionEventKind::ToolResult {
            id: "call-1".into(),
            ok: true,
        },
        SessionEventKind::TurnCompleted,
    ]
}

#[test]
fn exchanges_transcript_with_mock_external_agent() {
    let mut agent =
        MockExternalAgent::new(session("agent-1"), grant(vec![read_root()]), scripted());
    let mut client = MockHarnessClient::new(session("agent-1"), grant(vec![read_root()]));
    let (granted, transcript) = client.run(&mut agent).expect("transcript exchange");
    assert_eq!(granted.capabilities(), &[read_root()]);
    assert_eq!(transcript.len(), 4);
    assert_eq!(transcript[0].seq, 1);
    assert_eq!(transcript[3].kind, SessionEventKind::TurnCompleted);
}

#[test]
fn requested_capabilities_are_never_expanded() {
    let mut agent =
        MockExternalAgent::new(session("agent-1"), grant(vec![read_root()]), scripted());
    let mut client =
        MockHarnessClient::new(session("agent-1"), grant(vec![read_root(), net_host()]));
    let (granted, _) = client.run(&mut agent).expect("exchange");
    assert_eq!(granted.capabilities(), &[read_root()]);
    assert!(!granted.contains(&net_host()));
}

#[test]
fn child_grant_cannot_escalate_parent() {
    let parent = grant(vec![read_root()]);
    let requested = grant(vec![read_root(), net_host()]);
    let err = parent.narrow(&requested).expect_err("must deny");
    assert_eq!(err.code(), "capability_escalation");
    assert_eq!(
        parent.narrow(&grant(vec![read_root()])).expect("narrow"),
        grant(vec![read_root()])
    );
}

#[test]
fn rejects_incompatible_versions() {
    let mut agent = MockExternalAgent::new(session("agent-1"), grant(vec![]), vec![]);
    let hello = Message::Hello {
        version: ProtocolVersion::new(2, 0),
        capabilities: grant(vec![]),
    };
    let err = agent.handshake(&hello).expect_err("must reject");
    assert_eq!(err.code(), "unsupported_version");
}

#[test]
fn replay_guard_rejects_replayed_and_out_of_order_events() {
    let mut guard = ReplayGuard::new(session("agent-1"));
    let event = SessionEvent {
        seq: 1,
        session_id: session("agent-1"),
        kind: SessionEventKind::TurnCompleted,
    };
    guard.observe(&event).expect("first event");
    assert_eq!(
        guard.observe(&event).expect_err("replay").code(),
        "replayed_event"
    );
    let skipped = SessionEvent {
        seq: 3,
        session_id: session("agent-1"),
        kind: SessionEventKind::TurnCompleted,
    };
    assert_eq!(
        guard.observe(&skipped).expect_err("gap").code(),
        "replayed_event"
    );
    let wrong = SessionEvent {
        seq: 2,
        session_id: session("agent-2"),
        kind: SessionEventKind::TurnCompleted,
    };
    assert_eq!(
        guard.observe(&wrong).expect_err("wrong session").code(),
        "wrong_session"
    );
}

#[test]
fn rejects_malformed_and_oversized_frames() {
    assert_eq!(
        Frame::decode(b"{not json}\n")
            .expect_err("malformed")
            .code(),
        "malformed_message"
    );
    let oversized = vec![b'a'; MAX_MESSAGE_BYTES + 1];
    assert_eq!(
        Frame::decode(&oversized).expect_err("oversized").code(),
        "message_too_large"
    );
    let mut frame = Frame::new(Message::Hello {
        version: ProtocolVersion::CURRENT,
        capabilities: grant(vec![]),
    })
    .encode()
    .expect("encode");
    frame.extend_from_slice(b"garbage\n");
    assert!(Frame::decode(&frame).is_err());
}

#[test]
fn round_trips_fixture_frames() {
    for name in ["hello.json", "transcript.json"] {
        let path = format!("{}/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let bytes = std::fs::read(&path).expect("fixture readable");
        let frame = Frame::decode(&bytes).expect("fixture decodes");
        let encoded = frame.encode().expect("fixture encodes");
        assert_eq!(Frame::decode(&encoded).expect("re-decode"), frame);
    }
}

#[test]
fn transcript_with_duplicate_sequence_is_rejected() {
    let event = SessionEvent {
        seq: 1,
        session_id: session("agent-1"),
        kind: SessionEventKind::TurnCompleted,
    };
    let frame = Frame {
        version: ProtocolVersion::CURRENT,
        message: Message::Transcript {
            events: vec![event.clone(), event],
        },
    };
    assert_eq!(
        frame.validate().expect_err("duplicate").code(),
        "replayed_event"
    );
}

#[test]
fn cancellation_stops_events_and_is_acknowledged() {
    let mut agent = MockExternalAgent::new(session("agent-1"), grant(vec![]), scripted());
    let mut client = MockHarnessClient::new(session("agent-1"), grant(vec![]));
    client.run(&mut agent).expect("exchange");
    client.cancel(&mut agent, "user request").expect("cancel");
    assert!(agent.next_event().is_none());
    assert_eq!(
        agent.cancel(&"x".repeat(513)).expect_err("reason").code(),
        "reason_too_long"
    );
}

#[test]
fn transport_auth_is_independent_of_session_id() {
    let auth =
        SharedSecretAuth::new(b"correct horse battery staple", "external-agent").expect("auth");
    let good = TransportCredential::new(b"correct horse battery staple".to_vec()).expect("cred");
    let bad = TransportCredential::new(b"wrong secret value!!".to_vec()).expect("cred");
    let session_id = session("agent-1");

    assert_eq!(
        authenticate(&auth, None, &session_id)
            .expect_err("missing")
            .code(),
        "missing_credential"
    );
    assert_eq!(
        authenticate(&auth, Some(&bad), &session_id)
            .expect_err("bad")
            .code(),
        "invalid_credential"
    );
    let as_session = TransportCredential::new(b"agent-1-session-id".to_vec()).expect("cred");
    let as_session_id = session("agent-1-session-id");
    assert_eq!(
        authenticate(&auth, Some(&as_session), &as_session_id)
            .expect_err("session id")
            .code(),
        "session_id_as_credential"
    );
    let principal = authenticate(&auth, Some(&good), &session_id).expect("good");
    assert_eq!(principal.name, "external-agent");
}

#[test]
fn credential_debug_is_redacted() {
    let credential = TransportCredential::new(b"super secret credential".to_vec()).expect("cred");
    let debug = format!("{credential:?}");
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains("super secret"));
}

#[test]
fn rejects_invalid_capability_targets() {
    for capability in [
        Capability::FsRead {
            root: "../etc".into(),
        },
        Capability::FsRead {
            root: "/etc".into(),
        },
        Capability::Exec {
            program: "../bin/sh".into(),
        },
        Capability::Net {
            host: "bad host".into(),
        },
    ] {
        let err = CapabilityGrant::new(vec![capability]).expect_err("must reject");
        assert_eq!(err.code(), "invalid_capability");
    }
}

#[test]
fn rejects_duplicate_capabilities() {
    let err = CapabilityGrant::new(vec![read_root(), read_root()]).expect_err("duplicate");
    assert_eq!(err.code(), "invalid_capability");
}

#[test]
fn adapter_returns_no_events_before_handshake() {
    let mut agent = MockExternalAgent::new(session("agent-1"), grant(vec![]), scripted());
    assert!(agent.next_event().is_none());
    let hello = Message::Hello {
        version: ProtocolVersion::CURRENT,
        capabilities: grant(vec![]),
    };
    agent.handshake(&hello).expect("handshake");
    assert!(agent.next_event().is_some());
}

#[test]
fn frame_validation_rejects_unbounded_reason() {
    let frame = Frame::new(Message::Cancel {
        reason: "x".repeat(513),
    });
    assert_eq!(
        frame.encode().expect_err("reason").code(),
        "reason_too_long"
    );
}

#[test]
fn error_codes_are_stable() {
    let cases = [
        (AgentProtocolError::MalformedMessage, "malformed_message"),
        (AgentProtocolError::MissingCredential, "missing_credential"),
        (
            AgentProtocolError::CapabilityEscalation,
            "capability_escalation",
        ),
        (AgentProtocolError::StreamEnded, "stream_ended"),
    ];
    for (error, code) in cases {
        assert_eq!(error.code(), code);
    }
}
