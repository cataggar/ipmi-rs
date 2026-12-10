use super::*;
use crate::{
    app::{auth::AuthType, ColdReset, GetDeviceId, WarmReset},
    connection::CompletionErrorCode,
    Ipmi,
};
use std::{net::UdpSocket, thread, time::Instant};

#[cfg(any(feature = "rustcrypto-backend", feature = "symcrypt-backend"))]
#[test]
fn activation_deadline_and_cancellation_are_bounded() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut client = Rmcp::new(peer.local_addr().unwrap(), Duration::from_millis(90)).unwrap();
    let start = Instant::now();
    assert!(matches!(
        client.activate(true, Some("root"), Some(b"password")),
        Err(ActivationError::PongReceive(RmcpIpmiReceiveError::Timeout))
    ));
    assert!(start.elapsed() < Duration::from_secs(1));

    let mut client = Rmcp::new(peer.local_addr().unwrap(), Duration::from_secs(1)).unwrap();
    let token = client.cancellation_token();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        token.cancel();
    });
    let start = Instant::now();
    assert!(matches!(
        client.activate(true, Some("root"), Some(b"password")),
        Err(ActivationError::PongReceive(
            RmcpIpmiReceiveError::Cancelled
        ))
    ));
    assert!(start.elapsed() < Duration::from_millis(500));
}

#[cfg(any(feature = "rustcrypto-backend", feature = "symcrypt-backend"))]
#[test]
fn operational_activation_refuses_ipmi15_fallback() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let address = peer.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut input = [0; 4096];
        let (_, from) = peer.recv_from(&mut input).unwrap();
        let pong = ASFMessage {
            message_tag: 0xc8,
            message_type: ASFMessageType::Pong {
                enterprise_number: 4542,
                oem_data: 0,
                supported_entities: SupportedEntities { ipmi: true },
                supported_interactions: SupportedInteractions {
                    rcmp_security: false,
                    dmtf_dash: false,
                },
            },
        };
        let wire = RmcpHeader::new_asf(0xff).write_infallible(|b| pong.write_data(b));
        peer.send_to(&wire, from).unwrap();
        let (len, from) = peer.recv_from(&mut input).unwrap();
        let request = v1_5::Message::from_data(None, &input[4..len]).unwrap();
        let sequence = request.payload[4];
        let mut payload = vec![
            0x81, 0x1c, 0, 0x20, sequence, 0x38, 0, 0x0e, 0x81, 0, 1, 0, 0, 0, 0,
        ];
        payload[2] = checksum::Checksum::from_iter(payload[..2].iter().copied());
        payload.push(checksum::Checksum::from_iter(payload[3..].iter().copied()));
        let response = v1_5::Message {
            auth_type: AuthType::None,
            session_sequence_number: 0,
            session_id: 0,
            payload,
        };
        let wire = RmcpHeader::new_ipmi()
            .write(|b| response.write_data(None, b))
            .unwrap();
        peer.send_to(&wire, from).unwrap();
    });
    let mut client = Rmcp::new(address, Duration::from_secs(1)).unwrap();
    client.require_rmcp_plus(true);
    assert!(matches!(
        client.activate(true, Some("root"), Some(b"password")),
        Err(ActivationError::RmcpPlusRequired)
    ));
    server.join().unwrap();
}

#[test]
fn ambiguous_network_send_is_never_reported_as_safe_to_retry() {
    let io = || std::io::Error::new(std::io::ErrorKind::TimedOut, "send timed out");
    assert!(matches!(
        RmcpIpmiSendError::V1_5(V1_5WriteError::Io(io())).into_operation_error(),
        RmcpIpmiError::SendOutcomeUnknown(_)
    ));
    assert!(matches!(
        RmcpIpmiSendError::V2_0(V2_0WriteError::Io(io())).into_operation_error(),
        RmcpIpmiError::SendOutcomeUnknown(_)
    ));
    assert!(matches!(
        RmcpIpmiSendError::InvalidBridgeTarget.into_operation_error(),
        RmcpIpmiError::Send(RmcpIpmiSendError::InvalidBridgeTarget)
    ));
}

#[test]
fn implicit_provider_tracks_enabled_backends() {
    let expected = if cfg!(all(
        feature = "symcrypt-backend",
        not(feature = "rustcrypto-backend")
    )) {
        CryptoProvider::SymCrypt
    } else {
        CryptoProvider::RustCrypto
    };
    assert_eq!(CryptoProvider::default(), expected);
    assert_eq!(SessionConfig::new(None, None).provider, expected);
    assert_eq!(
        expected.ensure_available(),
        if cfg!(any(
            feature = "rustcrypto-backend",
            feature = "symcrypt-backend"
        )) {
            Ok(())
        } else {
            Err(CryptoBackendError::Unavailable)
        }
    );
}

#[test]
fn unavailable_backend_is_rejected_before_network_io() {
    for provider in [CryptoProvider::RustCrypto, CryptoProvider::SymCrypt] {
        if provider.ensure_available().is_ok() {
            continue;
        }
        let mut rmcp = Rmcp::new("127.0.0.1:1", Duration::from_millis(50)).unwrap();
        assert!(matches!(
            rmcp.activate_with_provider(CipherSuite::Id17, provider, None, None),
            Err(ActivationError::CryptoBackend(
                CryptoBackendError::Unavailable
            ))
        ));
        assert!(matches!(
            rmcp.activate_with_session_config(
                SessionConfig::new(None, None).with_provider(provider)
            ),
            Err(ActivationError::CryptoBackend(
                CryptoBackendError::Unavailable
            ))
        ));
        assert!(!rmcp.is_active());
    }
}

#[cfg(not(any(feature = "rustcrypto-backend", feature = "symcrypt-backend")))]
#[test]
fn no_backend_rejects_implicit_rmcp_plus_before_network_io() {
    let mut rmcp = Rmcp::new("127.0.0.1:1", Duration::from_millis(50)).unwrap();
    assert!(matches!(
        rmcp.activate(true, None, None),
        Err(ActivationError::CryptoBackend(
            CryptoBackendError::Unavailable
        ))
    ));
    assert!(matches!(
        rmcp.activate_with_cipher_suite(CipherSuite::Id3, None, None),
        Err(ActivationError::CryptoBackend(
            CryptoBackendError::Unavailable
        ))
    ));
    assert!(matches!(
        rmcp.activate_with_session_config(SessionConfig::new(None, None)),
        Err(ActivationError::CryptoBackend(
            CryptoBackendError::Unavailable
        ))
    ));
    assert!(!rmcp.is_active());
}

#[cfg(not(any(feature = "rustcrypto-backend", feature = "symcrypt-backend")))]
#[test]
fn no_backend_can_activate_ipmi15_without_crypto() {
    let peer = UdpSocket::bind("[::1]:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let address = peer.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut input = [0; 1024];
        let (_, from) = peer.recv_from(&mut input).unwrap();
        let pong = ASFMessage {
            message_tag: 0xc8,
            message_type: ASFMessageType::Pong {
                enterprise_number: 4542,
                oem_data: 0,
                supported_entities: SupportedEntities { ipmi: true },
                supported_interactions: SupportedInteractions {
                    rcmp_security: false,
                    dmtf_dash: false,
                },
            },
        };
        let wire = RmcpHeader::new_asf(0xff).write_infallible(|b| pong.write_data(b));
        peer.send_to(&wire, from).unwrap();

        let challenge = [&[0x34, 0x12, 0, 0][..], &[0x42; 16]].concat();
        for (command, session_id, seq, body) in [
            (0x38, 0, 0, &[0x0e, 0x81, 0, 1, 0, 0, 0, 0][..]),
            (0x39, 0, 0, challenge.as_slice()),
            (0x3a, 0x1234, 0, &[0, 0x34, 0x12, 0, 0, 1, 0, 0, 0, 4][..]),
            (0x3b, 0x1234, 1, &[4][..]),
        ] {
            let (len, from) = peer.recv_from(&mut input).unwrap();
            let request = v1_5::Message::from_data(None, &input[4..len]).unwrap();
            assert_eq!(request.payload[5], command);
            let mut payload = vec![0x81, 0x1c, 0, 0x20, request.payload[4], command, 0];
            payload[2] = checksum::Checksum::from_iter(payload[..2].iter().copied());
            payload.extend_from_slice(body);
            payload.push(checksum::Checksum::from_iter(payload[3..].iter().copied()));
            let response = v1_5::Message {
                auth_type: AuthType::None,
                session_sequence_number: seq,
                session_id,
                payload,
            };
            let wire = RmcpHeader::new_ipmi()
                .write(|buffer| response.write_data(None, buffer))
                .unwrap();
            peer.send_to(&wire, from).unwrap();
        }
    });
    let mut rmcp = Rmcp::new(address, Duration::from_secs(1)).unwrap();
    rmcp.activate(false, None, None).unwrap();
    assert!(rmcp.is_active());
    assert!(!rmcp.is_rmcp_plus());
    assert_eq!(rmcp.active_privilege(), Some(PrivilegeLevel::Administrator));
    server.join().unwrap();
    assert!(matches!(
        rmcp.activate_with_provider(CipherSuite::Id17, CryptoProvider::RustCrypto, None, None),
        Err(ActivationError::CryptoBackend(
            CryptoBackendError::Unavailable
        ))
    ));
    assert!(rmcp.is_active());
    assert!(!rmcp.is_rmcp_plus());
    assert_eq!(rmcp.active_privilege(), Some(PrivilegeLevel::Administrator));
}

const V15_PASSWORD: [u8; 16] = *b"ipmi15-test-pass";

fn serve_ipmi15_handshake(peer: &UdpSocket, session_id: u32, privilege: PrivilegeLevel) {
    let mut input = [0u8; 1024];
    let (_, from) = peer.recv_from(&mut input).unwrap();
    let pong = ASFMessage {
        message_tag: 0xc8,
        message_type: ASFMessageType::Pong {
            enterprise_number: 4542,
            oem_data: 0,
            supported_entities: SupportedEntities { ipmi: true },
            supported_interactions: SupportedInteractions {
                rcmp_security: false,
                dmtf_dash: false,
            },
        },
    };
    let wire = RmcpHeader::new_asf(0xff).write_infallible(|b| pong.write_data(b));
    peer.send_to(&wire, from).unwrap();

    let sid = session_id.to_le_bytes();
    let challenge = [&sid[..], &[0x42; 16]].concat();
    let activate_body = [
        u8::from(AuthType::MD2),
        sid[0],
        sid[1],
        sid[2],
        sid[3],
        10,
        0,
        0,
        0,
        u8::from(privilege),
    ];
    for (command, authenticated, resp_sid, body) in [
        (0x38, false, 0, &[0x0e, 0x82, 0, 1, 0, 0, 0, 0][..]),
        (0x39, false, 0, challenge.as_slice()),
        (0x3a, true, session_id, &activate_body[..]),
    ] {
        let (len, from) = peer.recv_from(&mut input).unwrap();
        let key = authenticated.then_some(&V15_PASSWORD);
        let request = v1_5::Message::from_data(key, &input[4..len]).unwrap();
        assert_eq!(request.payload[5], command);
        if command == 0x38 {
            assert_eq!(request.payload[7], u8::from(privilege));
        }
        let mut payload = vec![0x81, 0x1c, 0, 0x20, request.payload[4], command, 0];
        payload[2] = checksum::Checksum::from_iter(payload[..2].iter().copied());
        payload.extend_from_slice(body);
        payload.push(checksum::Checksum::from_iter(payload[3..].iter().copied()));
        let response = v1_5::Message {
            auth_type: if authenticated {
                AuthType::MD2
            } else {
                AuthType::None
            },
            session_sequence_number: 0,
            session_id: resp_sid,
            payload,
        };
        let wire = RmcpHeader::new_ipmi()
            .write(|buffer| response.write_data(key, buffer))
            .unwrap();
        peer.send_to(&wire, from).unwrap();
    }
}

fn recv_v15_auth(peer: &UdpSocket, session_id: u32) -> (v1_5::Message, std::net::SocketAddr) {
    let mut input = [0u8; 1024];
    let (len, from) = peer.recv_from(&mut input).unwrap();
    let msg = v1_5::Message::from_data(Some(&V15_PASSWORD), &input[4..len]).unwrap();
    assert_eq!(msg.session_id, session_id);
    assert_eq!(msg.auth_type, AuthType::MD2);
    (msg, from)
}

fn reply_v15_auth(
    peer: &UdpSocket,
    from: std::net::SocketAddr,
    session_id: u32,
    seq: u32,
    request: &v1_5::Message,
    cc: u8,
    body: &[u8],
) {
    let q = &request.payload;
    let mut payload = vec![q[3], q[1] + 4, 0, q[0], q[4], q[5], cc];
    payload[2] = checksum::Checksum::from_iter(payload[..2].iter().copied());
    payload.extend_from_slice(body);
    payload.push(checksum::Checksum::from_iter(payload[3..].iter().copied()));
    let response = v1_5::Message {
        auth_type: AuthType::MD2,
        session_sequence_number: seq,
        session_id,
        payload,
    };
    let wire = RmcpHeader::new_ipmi()
        .write(|buffer| response.write_data(Some(&V15_PASSWORD), buffer))
        .unwrap();
    peer.send_to(&wire, from).unwrap();
}

#[test]
fn ipmi15_set_session_privilege_skips_user_elevates_higher_and_cleans_up_failures() {
    // User privilege does not send 0x3b; Operator and Administrator send 0x3b.
    for privilege in [
        PrivilegeLevel::User,
        PrivilegeLevel::Operator,
        PrivilegeLevel::Administrator,
    ] {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, 0x1234, privilege);
            let mut seq = 1u32;
            if u8::from(privilege) > u8::from(PrivilegeLevel::User) {
                let (set_priv, from) = recv_v15_auth(&peer, 0x1234);
                assert_eq!(set_priv.payload[5], 0x3b);
                assert_eq!(&set_priv.payload[6..7], &[u8::from(privilege)]);
                reply_v15_auth(
                    &peer,
                    from,
                    0x1234,
                    seq,
                    &set_priv,
                    0,
                    &[u8::from(privilege)],
                );
                seq += 1;
            }
            let (close_req, from) = recv_v15_auth(&peer, 0x1234);
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(&close_req.payload[6..10], &0x1234u32.to_le_bytes());
            reply_v15_auth(&peer, from, 0x1234, seq, &close_req, 0, &[]);
        });
        let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD)).with_privilege(privilege),
        )
        .unwrap();
        assert_eq!(rmcp.active_privilege(), Some(privilege));
        rmcp.deactivate().unwrap();
        server.join().unwrap();
    }

    // Rejection (0x80, 0x81, 0xd4) or echoed lower privilege closes the opened session.
    for (cc, body) in [
        (0x80u8, &[][..]),
        (0x81u8, &[][..]),
        (0xd4u8, &[][..]),
        (0x00u8, &[u8::from(PrivilegeLevel::User)][..]),
    ] {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let expected_body = body.to_vec();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, 0x1234, PrivilegeLevel::Administrator);
            let (set_priv, from) = recv_v15_auth(&peer, 0x1234);
            assert_eq!(set_priv.payload[5], 0x3b);
            assert_eq!(&set_priv.payload[6..7], &[4]);
            reply_v15_auth(&peer, from, 0x1234, 1, &set_priv, cc, &expected_body);

            let (close_req, from) = recv_v15_auth(&peer, 0x1234);
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(&close_req.payload[6..10], &0x1234u32.to_le_bytes());
            reply_v15_auth(&peer, from, 0x1234, 2, &close_req, 0, &[]);

            peer.set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            assert!(peer.recv_from(&mut [0u8; 1024]).is_err());
        });
        let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let err = rmcp
            .activate(false, Some("admin"), Some(&V15_PASSWORD))
            .unwrap_err();
        assert!(!rmcp.is_active());
        assert_eq!(rmcp.active_privilege(), None);
        match cc {
            0x80 => assert!(matches!(
                err,
                ActivationError::SetSessionPrivilegeLevel(IpmiError::Command {
                    error: SetSessionPrivilegeLevelError::LevelNotAvailableForUser,
                    ..
                })
            )),
            0x81 => assert!(matches!(
                err,
                ActivationError::SetSessionPrivilegeLevel(IpmiError::Command {
                    error: SetSessionPrivilegeLevelError::ExceedsPrivilegeLimit,
                    ..
                })
            )),
            0xd4 => assert!(matches!(
                err,
                ActivationError::SetSessionPrivilegeLevel(IpmiError::Failed {
                    completion_code: CompletionErrorCode::InsufficientPrivilege,
                    ..
                })
            )),
            0x00 => assert!(matches!(
                err,
                ActivationError::SessionPrivilegeLevelMismatch {
                    requested: PrivilegeLevel::Administrator,
                    active: PrivilegeLevel::User,
                }
            )),
            _ => unreachable!(),
        }
        drop(rmcp);
        server.join().unwrap();
    }
}

#[test]
fn ipmi15_deactivate_errors_reactivation_drop_and_bmc_reset_skip() {
    let mut inactive = Rmcp::new("127.0.0.1:623", Duration::from_millis(50)).unwrap();
    assert!(matches!(
        inactive.deactivate(),
        Err(DeactivationError::NotActive)
    ));
    let mut inactive_ipmi = Ipmi::new(inactive);
    assert!(matches!(
        inactive_ipmi.deactivate(),
        Err(DeactivationError::NotActive)
    ));

    // 1. Deactivate rejection (0x87) and timeout both clear local state and Drop sends nothing.
    for reply_87 in [true, false] {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, 0x1234, PrivilegeLevel::User);
            let (close_req, from) = recv_v15_auth(&peer, 0x1234);
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(&close_req.payload[6..10], &0x1234u32.to_le_bytes());
            if reply_87 {
                reply_v15_auth(&peer, from, 0x1234, 1, &close_req, 0x87, &[]);
            }
            peer.set_read_timeout(Some(Duration::from_millis(160)))
                .unwrap();
            assert!(peer.recv_from(&mut [0u8; 1024]).is_err());
        });
        let mut rmcp = Rmcp::new(address, Duration::from_millis(90)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
        let result = rmcp.deactivate();
        if reply_87 {
            assert!(matches!(
                result,
                Err(DeactivationError::CloseSession(IpmiError::Command {
                    error: CloseSessionError::InvalidSessionId,
                    ..
                }))
            ));
        } else {
            assert!(matches!(
                result,
                Err(DeactivationError::CloseSession(IpmiError::Connection(
                    RmcpIpmiError::OutcomeUnknown(RmcpIpmiReceiveError::Timeout)
                )))
            ));
        }
        assert!(!rmcp.is_active());
        assert_eq!(rmcp.active_privilege(), None);
        assert!(matches!(rmcp.close(), Err(DeactivationError::NotActive)));
        drop(rmcp);
        server.join().unwrap();
    }

    // 2. Reactivation closes first session; Drop closes second session.
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let address = peer.local_addr().unwrap();
    let server = thread::spawn(move || {
        for sid in [0x1234u32, 0x5678u32] {
            serve_ipmi15_handshake(&peer, sid, PrivilegeLevel::User);
            let (close_req, from) = recv_v15_auth(&peer, sid);
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(&close_req.payload[6..10], &sid.to_le_bytes());
            reply_v15_auth(&peer, from, sid, 1, &close_req, 0, &[]);
        }
    });
    let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
    for _ in 0..2 {
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
    }
    drop(rmcp);
    server.join().unwrap();

    // 3. ColdReset (acknowledged or timed out) and WarmReset skip CloseSession on Drop.
    for (reset_cmd, ack_reset) in [(0x02u8, true), (0x02u8, false), (0x03u8, true)] {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, 0x1234, PrivilegeLevel::User);
            let (reset_req, from) = recv_v15_auth(&peer, 0x1234);
            assert_eq!(reset_req.payload[5], reset_cmd);
            if ack_reset {
                reply_v15_auth(&peer, from, 0x1234, 1, &reset_req, 0, &[]);
            }
            peer.set_read_timeout(Some(Duration::from_millis(150)))
                .unwrap();
            assert!(peer.recv_from(&mut [0u8; 1024]).is_err());
        });
        let timeout = if ack_reset {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(90)
        };
        let mut rmcp = Rmcp::new(address, timeout).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
        let reset_result = if reset_cmd == 0x02 {
            Ipmi::new(&mut rmcp).send_recv(ColdReset)
        } else {
            Ipmi::new(&mut rmcp).send_recv(WarmReset)
        };
        if ack_reset {
            reset_result.unwrap();
        } else {
            assert!(reset_result.is_err());
        }
        let start = Instant::now();
        drop(rmcp);
        assert!(start.elapsed() < Duration::from_millis(50));
        server.join().unwrap();
    }
}

#[test]
fn ipmi15_exhausted_budget_cancelled_token_and_cold_reset_deactivate() {
    let device_id_body = [
        0x20u8, 0x01, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    // 1a. Exhaust ipmb_sequence_budget() to Some(0), then verify rmcp.deactivate() uses seq 63.
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let address = peer.local_addr().unwrap();
    let server = thread::spawn(move || {
        serve_ipmi15_handshake(&peer, 0x1234, PrivilegeLevel::Administrator);
        let (set_priv, from) = recv_v15_auth(&peer, 0x1234);
        assert_eq!(set_priv.payload[5], 0x3b);
        assert_eq!(set_priv.payload[4] >> 2, 3);
        reply_v15_auth(&peer, from, 0x1234, 1, &set_priv, 0, &[4]);

        for i in 0..59u32 {
            let (req, from) = recv_v15_auth(&peer, 0x1234);
            assert_eq!(req.payload[5], 0x01);
            assert_eq!(req.payload[4] >> 2, (4 + i) as u8);
            reply_v15_auth(&peer, from, 0x1234, 2 + i, &req, 0, &device_id_body);
        }

        let (close_req, from) = recv_v15_auth(&peer, 0x1234);
        assert_eq!(close_req.payload[5], 0x3c);
        assert_eq!(close_req.payload[4] >> 2, 63);
        assert_eq!(&close_req.payload[6..10], &0x1234u32.to_le_bytes());
        reply_v15_auth(&peer, from, 0x1234, 61, &close_req, 0, &[]);
    });
    let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
    rmcp.activate(false, Some("admin"), Some(&V15_PASSWORD))
        .unwrap();
    assert_eq!(rmcp.ipmb_sequence_budget(), Some(59));
    for _ in 0..59 {
        Ipmi::new(&mut rmcp).send_recv(GetDeviceId).unwrap();
    }
    assert_eq!(rmcp.ipmb_sequence_budget(), Some(0));
    assert!(matches!(
        Ipmi::new(&mut rmcp).send_recv(GetDeviceId),
        Err(IpmiError::Connection(RmcpIpmiError::Send(
            RmcpIpmiSendError::IpmbSequenceExhausted
        )))
    ));
    rmcp.deactivate().unwrap();
    assert!(!rmcp.is_active());
    server.join().unwrap();

    // 1b. Exhaust ipmb_sequence_budget() to Some(0), then verify reactivation and Drop use seq 63.
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let address = peer.local_addr().unwrap();
    let server = thread::spawn(move || {
        for sid in [0x1234u32, 0x5678u32] {
            serve_ipmi15_handshake(&peer, sid, PrivilegeLevel::User);
            for i in 0..60u32 {
                let (req, from) = recv_v15_auth(&peer, sid);
                assert_eq!(req.payload[5], 0x01);
                assert_eq!(req.payload[4] >> 2, (3 + i) as u8);
                reply_v15_auth(&peer, from, sid, 1 + i, &req, 0, &device_id_body);
            }
            let (close_req, from) = recv_v15_auth(&peer, sid);
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(close_req.payload[4] >> 2, 63);
            assert_eq!(&close_req.payload[6..10], &sid.to_le_bytes());
            reply_v15_auth(&peer, from, sid, 61, &close_req, 0, &[]);
        }
    });
    let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
    for _ in 0..2 {
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
        assert_eq!(rmcp.ipmb_sequence_budget(), Some(60));
        for _ in 0..60 {
            Ipmi::new(&mut rmcp).send_recv(GetDeviceId).unwrap();
        }
        assert_eq!(rmcp.ipmb_sequence_budget(), Some(0));
    }
    drop(rmcp);
    server.join().unwrap();

    // 2. Sticky cancelled CancellationToken still sends CloseSession on rmcp.deactivate().
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let address = peer.local_addr().unwrap();
    let server = thread::spawn(move || {
        serve_ipmi15_handshake(&peer, 0x1234, PrivilegeLevel::User);
        let (close_req, from) = recv_v15_auth(&peer, 0x1234);
        assert_eq!(close_req.payload[5], 0x3c);
        assert_eq!(&close_req.payload[6..10], &0x1234u32.to_le_bytes());
        reply_v15_auth(&peer, from, 0x1234, 1, &close_req, 0, &[]);
    });
    let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
    rmcp.activate_with_selection(
        false,
        None,
        SessionConfig::new(Some("admin"), Some(&V15_PASSWORD)).with_privilege(PrivilegeLevel::User),
    )
    .unwrap();
    rmcp.cancellation_token().cancel();
    assert!(matches!(
        Ipmi::new(&mut rmcp).send_recv(GetDeviceId),
        Err(IpmiError::Connection(RmcpIpmiError::Send(
            RmcpIpmiSendError::Cancelled
        )))
    ));
    rmcp.deactivate().unwrap();
    assert!(!rmcp.is_active());
    assert!(rmcp.cancellation_token().is_cancelled());
    server.join().unwrap();

    // 3. ColdReset (App 0x02) makes explicit rmcp.deactivate() return Ok(()) immediately (<200ms).
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let address = peer.local_addr().unwrap();
    let server = thread::spawn(move || {
        serve_ipmi15_handshake(&peer, 0x1234, PrivilegeLevel::User);
        let (reset_req, from) = recv_v15_auth(&peer, 0x1234);
        assert_eq!(reset_req.payload[5], 0x02);
        reply_v15_auth(&peer, from, 0x1234, 1, &reset_req, 0, &[]);
        peer.set_read_timeout(Some(Duration::from_millis(120)))
            .unwrap();
        assert!(peer.recv_from(&mut [0u8; 1024]).is_err());
    });
    let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
    rmcp.activate_with_selection(
        false,
        None,
        SessionConfig::new(Some("admin"), Some(&V15_PASSWORD)).with_privilege(PrivilegeLevel::User),
    )
    .unwrap();
    Ipmi::new(&mut rmcp).send_recv(ColdReset).unwrap();
    let start = Instant::now();
    rmcp.deactivate().unwrap();
    assert!(start.elapsed() < Duration::from_millis(200));
    assert!(!rmcp.is_active());
    assert!(matches!(
        rmcp.deactivate(),
        Err(DeactivationError::NotActive)
    ));
    server.join().unwrap();
}

#[test]
fn rejected_bmc_reset_keeps_session_healthy_for_close_session() {
    for use_split_send_recv in [false, true] {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, 0x1234, PrivilegeLevel::User);
            let (reset_req, from) = recv_v15_auth(&peer, 0x1234);
            assert_eq!(reset_req.payload[5], 0x02);
            reply_v15_auth(&peer, from, 0x1234, 1, &reset_req, 0xd4, &[]);

            let (close_req, from) = recv_v15_auth(&peer, 0x1234);
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(&close_req.payload[6..10], &0x1234u32.to_le_bytes());
            reply_v15_auth(&peer, from, 0x1234, 2, &close_req, 0, &[]);
        });
        let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();

        if use_split_send_recv {
            let mut req = crate::connection::Request::new(
                ColdReset.into(),
                crate::connection::RequestTargetAddress::Bmc(crate::connection::LogicalUnit::Zero),
            );
            rmcp.send(&mut req).unwrap();
            let resp = rmcp.recv().unwrap();
            assert_eq!(resp.cc(), 0xd4);
        } else {
            assert!(matches!(
                Ipmi::new(&mut rmcp).send_recv(ColdReset),
                Err(IpmiError::Failed {
                    completion_code: CompletionErrorCode::InsufficientPrivilege,
                    ..
                })
            ));
        }

        rmcp.deactivate().unwrap();
        assert!(!rmcp.is_active());
        server.join().unwrap();
    }
}

#[test]
fn deactivate_without_session_is_not_active() {
    // `Rmcp::new` only resolves the address; `deactivate` must return
    // before any socket is bound or any packet is sent.
    let mut rmcp = Rmcp::new("127.0.0.1:623", Duration::from_millis(10)).expect("resolve address");

    assert!(matches!(
        rmcp.deactivate(),
        Err(DeactivationError::NotActive)
    ));
    assert!(!rmcp.is_active());
}

#[test]
fn deactivate_and_reactivate_close_previous_session_after_prechecks() {
    fn serve_v15_activation(peer: &UdpSocket, session_id: u32) -> std::net::SocketAddr {
        let mut input = [0; 1024];
        let (_, from) = peer.recv_from(&mut input).unwrap();
        let pong = ASFMessage {
            message_tag: 0xc8,
            message_type: ASFMessageType::Pong {
                enterprise_number: 4542,
                oem_data: 0,
                supported_entities: SupportedEntities { ipmi: true },
                supported_interactions: SupportedInteractions {
                    rcmp_security: false,
                    dmtf_dash: false,
                },
            },
        };
        let wire = RmcpHeader::new_asf(0xff).write_infallible(|b| pong.write_data(b));
        peer.send_to(&wire, from).unwrap();

        let id_bytes = session_id.to_le_bytes();
        let challenge = [&id_bytes[..], &[0x42; 16]].concat();
        let activated = [&[0][..], &id_bytes[..], &[1, 0, 0, 0, 4][..]].concat();
        for (command, resp_session_id, seq, body) in [
            (0x38, 0, 0, &[0x0e, 0x81, 0, 1, 0, 0, 0, 0][..]),
            (0x39, 0, 0, challenge.as_slice()),
            (0x3a, session_id, 0, activated.as_slice()),
            (0x3b, session_id, 1, &[4][..]),
        ] {
            let (len, sender) = peer.recv_from(&mut input).unwrap();
            assert_eq!(sender, from);
            let request = v1_5::Message::from_data(None, &input[4..len]).unwrap();
            assert_eq!(request.payload[5], command);
            if command == 0x3b {
                assert_eq!(&request.payload[6..7], &[4]);
            }
            let mut payload = vec![0x81, 0x1c, 0, 0x20, request.payload[4], command, 0];
            payload[2] = checksum::Checksum::from_iter(payload[..2].iter().copied());
            payload.extend_from_slice(body);
            payload.push(checksum::Checksum::from_iter(payload[3..].iter().copied()));
            let response = v1_5::Message {
                auth_type: AuthType::None,
                session_sequence_number: seq,
                session_id: resp_session_id,
                payload,
            };
            let wire = RmcpHeader::new_ipmi()
                .write(|buffer| response.write_data(None, buffer))
                .unwrap();
            peer.send_to(&wire, from).unwrap();
        }
        from
    }

    fn expect_close_session(
        peer: &UdpSocket,
        expected_from: std::net::SocketAddr,
        session_id: u32,
    ) {
        let mut input = [0; 1024];
        let (len, from) = peer.recv_from(&mut input).unwrap();
        assert_eq!(from, expected_from);
        let request = v1_5::Message::from_data(None, &input[4..len]).unwrap();
        assert_eq!(request.session_id, session_id);
        assert_eq!(request.payload[5], 0x3c);
        assert_eq!(&request.payload[6..10], &session_id.to_le_bytes());
        let mut payload = vec![0x81, 0x1c, 0, 0x20, request.payload[4], 0x3c, 0];
        payload[2] = checksum::Checksum::from_iter(payload[..2].iter().copied());
        payload.push(checksum::Checksum::from_iter(payload[3..].iter().copied()));
        let response = v1_5::Message {
            auth_type: AuthType::None,
            session_sequence_number: 2,
            session_id,
            payload,
        };
        let wire = RmcpHeader::new_ipmi()
            .write(|buffer| response.write_data(None, buffer))
            .unwrap();
        peer.send_to(&wire, from).unwrap();
    }

    let peer = UdpSocket::bind("[::1]:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let address = peer.local_addr().unwrap();
    let server = thread::spawn(move || {
        let first = serve_v15_activation(&peer, 0x1234);
        expect_close_session(&peer, first, 0x1234);
        let second = serve_v15_activation(&peer, 0x5678);
        assert_ne!(first, second);
        expect_close_session(&peer, second, 0x5678);
    });

    let mut rmcp = Rmcp::new(address, Duration::from_secs(1)).unwrap();
    rmcp.activate(false, None, None).unwrap();
    assert!(rmcp.is_active());

    assert!(matches!(
        rmcp.activate_with_cipher_suite(CipherSuite::Id16, None, None),
        Err(ActivationError::UnsupportedCipherSuite(CipherSuite::Id16))
    ));
    assert!(rmcp.is_active());

    rmcp.activate(false, None, None).unwrap();
    assert!(rmcp.is_active());

    rmcp.deactivate().unwrap();
    assert!(!rmcp.is_active());
    server.join().unwrap();
}

#[test]
fn ipmi15_direct_close_session_tracks_own_session_and_skips_duplicate_drop() {
    use crate::connection::{
        Address, Channel, IpmbTarget, LogicalUnit, Request, RequestTargetAddress,
    };
    use std::num::{NonZeroU32, NonZeroU8};

    let own_id = NonZeroU32::new(0x1234).unwrap();
    let other_id = NonZeroU32::new(0x5678).unwrap();

    // 1. Direct CloseSession::by_id(own_id) succeeding (send_recv and send_recv_deadline):
    // clears active state, makes deactivate() return NotActive, and Drop sends no second close.
    for use_deadline in [false, true] {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, own_id.get(), PrivilegeLevel::User);
            let (close_req, from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(&close_req.payload[6..10], &own_id.get().to_le_bytes());
            reply_v15_auth(&peer, from, own_id.get(), 1, &close_req, 0, &[]);
            peer.set_read_timeout(Some(Duration::from_millis(120)))
                .unwrap();
            assert!(peer.recv_from(&mut [0u8; 1024]).is_err());
        });

        let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();

        // Check target classification directly against the active IPMI 1.5 state.
        let active = rmcp.active_state.as_ref().unwrap();
        let bmc_own = Request::new(
            CloseSession::by_id(own_id).into(),
            RequestTargetAddress::Bmc(LogicalUnit::Zero),
        );
        let bmc_or_ipmb_own = Request::new(
            CloseSession::by_id(own_id).into(),
            RequestTargetAddress::BmcOrIpmb(Address(0x20), Channel::Primary, LogicalUnit::Zero),
        );
        let bridged_own = Request::new(
            CloseSession::by_id(own_id).into(),
            RequestTargetAddress::Bridged {
                target: IpmbTarget::new(Address(0x22), Channel::new(6).unwrap(), LogicalUnit::Zero),
                transit: None,
            },
        );
        let bmc_other_addr = Request::new(
            CloseSession::by_id(own_id).into(),
            RequestTargetAddress::BmcOrIpmb(Address(0x22), Channel::Primary, LogicalUnit::Zero),
        );
        let handle_req = Request::new(
            CloseSession::by_handle(NonZeroU8::new(1).unwrap()).into(),
            RequestTargetAddress::Bmc(LogicalUnit::Zero),
        );
        let other_id_req = Request::new(
            CloseSession::by_id(other_id).into(),
            RequestTargetAddress::Bmc(LogicalUnit::Zero),
        );
        assert!(active.targets_own_close_session(&bmc_own));
        assert!(active.targets_own_close_session(&bmc_or_ipmb_own));
        assert!(!active.targets_own_close_session(&bridged_own));
        assert!(!active.targets_own_close_session(&bmc_other_addr));
        assert!(!active.targets_own_close_session(&handle_req));
        assert!(!active.targets_own_close_session(&other_id_req));

        if use_deadline {
            let mut req = Request::new(
                CloseSession::by_id(own_id).into(),
                RequestTargetAddress::Bmc(LogicalUnit::Zero),
            );
            let token = rmcp.cancellation_token();
            let resp = rmcp
                .send_recv_deadline(&mut req, Instant::now() + Duration::from_secs(2), &token)
                .unwrap();
            assert_eq!(resp.cc(), 0);
        } else {
            Ipmi::new(&mut rmcp)
                .send_recv(CloseSession::by_id(own_id))
                .unwrap();
        }
        assert!(!rmcp.is_active());
        assert_eq!(rmcp.active_privilege(), None);
        assert!(matches!(
            rmcp.deactivate(),
            Err(DeactivationError::NotActive)
        ));
        let drop_start = Instant::now();
        drop(rmcp);
        assert!(drop_start.elapsed() < Duration::from_millis(100));
        server.join().unwrap();
    }

    // 2. Direct CloseSession::by_id(own_id) timing out (ambiguous outcome):
    // clears active state and Drop sends no duplicate close.
    {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, own_id.get(), PrivilegeLevel::User);
            let (close_req, _from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(&close_req.payload[6..10], &own_id.get().to_le_bytes());
            peer.set_read_timeout(Some(Duration::from_millis(180)))
                .unwrap();
            assert!(peer.recv_from(&mut [0u8; 1024]).is_err());
        });
        let mut rmcp = Rmcp::new(address, Duration::from_millis(80)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
        assert!(matches!(
            Ipmi::new(&mut rmcp).send_recv(CloseSession::by_id(own_id)),
            Err(IpmiError::Connection(RmcpIpmiError::OutcomeUnknown(
                RmcpIpmiReceiveError::Timeout
            )))
        ));
        assert!(!rmcp.is_active());
        assert!(matches!(
            rmcp.deactivate(),
            Err(DeactivationError::NotActive)
        ));
        let drop_start = Instant::now();
        drop(rmcp);
        assert!(drop_start.elapsed() < Duration::from_millis(100));
        server.join().unwrap();
    }

    // 3. Direct CloseSession::by_id(own_id) rejected with 0x87 keeps session active & healthy.
    {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, own_id.get(), PrivilegeLevel::User);
            let (first_close, from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(first_close.payload[5], 0x3c);
            assert_eq!(&first_close.payload[6..10], &own_id.get().to_le_bytes());
            reply_v15_auth(&peer, from, own_id.get(), 1, &first_close, 0x87, &[]);

            let (second_close, from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(second_close.payload[5], 0x3c);
            assert_eq!(&second_close.payload[6..10], &own_id.get().to_le_bytes());
            reply_v15_auth(&peer, from, own_id.get(), 2, &second_close, 0, &[]);
        });
        let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
        assert!(matches!(
            Ipmi::new(&mut rmcp).send_recv(CloseSession::by_id(own_id)),
            Err(IpmiError::Command {
                error: CloseSessionError::InvalidSessionId,
                ..
            })
        ));
        assert!(rmcp.is_active());
        rmcp.deactivate().unwrap();
        assert!(!rmcp.is_active());
        server.join().unwrap();
    }

    // 4. Direct CloseSession::by_id(other_id) and 5-byte CloseSession::by_handle keep session active.
    for close_cmd in [
        CloseSession::by_id(other_id),
        CloseSession::by_handle(NonZeroU8::new(0x03).unwrap()),
    ] {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, own_id.get(), PrivilegeLevel::User);
            let (other_close, from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(other_close.payload[5], 0x3c);
            reply_v15_auth(&peer, from, own_id.get(), 1, &other_close, 0, &[]);

            let (own_close, from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(own_close.payload[5], 0x3c);
            assert_eq!(&own_close.payload[6..10], &own_id.get().to_le_bytes());
            reply_v15_auth(&peer, from, own_id.get(), 2, &own_close, 0, &[]);
        });
        let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
        Ipmi::new(&mut rmcp).send_recv(close_cmd).unwrap();
        assert!(rmcp.is_active());
        rmcp.deactivate().unwrap();
        assert!(!rmcp.is_active());
        server.join().unwrap();
    }

    // 5. Split send() + recv() of CloseSession::by_id(own_id):
    //    - cc == 0 clears active state and Drop sends nothing
    //    - cc == 0x87 restores healthy active state so deactivate() sends CloseSession
    //    - send() without recv() followed by Drop sends no duplicate CloseSession
    {
        // 5a: cc == 0
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, own_id.get(), PrivilegeLevel::User);
            let (close_req, from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(&close_req.payload[6..10], &own_id.get().to_le_bytes());
            reply_v15_auth(&peer, from, own_id.get(), 1, &close_req, 0, &[]);
            peer.set_read_timeout(Some(Duration::from_millis(120)))
                .unwrap();
            assert!(peer.recv_from(&mut [0u8; 1024]).is_err());
        });
        let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
        let mut req = Request::new(
            CloseSession::by_id(own_id).into(),
            RequestTargetAddress::Bmc(LogicalUnit::Zero),
        );
        rmcp.send(&mut req).unwrap();
        let resp = rmcp.recv().unwrap();
        assert_eq!(resp.cc(), 0);
        assert!(!rmcp.is_active());
        assert!(matches!(
            rmcp.deactivate(),
            Err(DeactivationError::NotActive)
        ));
        let drop_start = Instant::now();
        drop(rmcp);
        assert!(drop_start.elapsed() < Duration::from_millis(100));
        server.join().unwrap();

        // 5b: cc == 0x87
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, own_id.get(), PrivilegeLevel::User);
            let (first_close, from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(first_close.payload[5], 0x3c);
            reply_v15_auth(&peer, from, own_id.get(), 1, &first_close, 0x87, &[]);

            let (second_close, from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(second_close.payload[5], 0x3c);
            assert_eq!(&second_close.payload[6..10], &own_id.get().to_le_bytes());
            reply_v15_auth(&peer, from, own_id.get(), 2, &second_close, 0, &[]);
        });
        let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
        let mut req = Request::new(
            CloseSession::by_id(own_id).into(),
            RequestTargetAddress::Bmc(LogicalUnit::Zero),
        );
        rmcp.send(&mut req).unwrap();
        let resp = rmcp.recv().unwrap();
        assert_eq!(resp.cc(), 0x87);
        assert!(rmcp.is_active());
        rmcp.deactivate().unwrap();
        assert!(!rmcp.is_active());
        server.join().unwrap();

        // 5c: send() without recv() followed by Drop sends no duplicate CloseSession
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = peer.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_ipmi15_handshake(&peer, own_id.get(), PrivilegeLevel::User);
            let (close_req, _from) = recv_v15_auth(&peer, own_id.get());
            assert_eq!(close_req.payload[5], 0x3c);
            assert_eq!(&close_req.payload[6..10], &own_id.get().to_le_bytes());
            peer.set_read_timeout(Some(Duration::from_millis(120)))
                .unwrap();
            assert!(peer.recv_from(&mut [0u8; 1024]).is_err());
        });
        let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        rmcp.activate_with_selection(
            false,
            None,
            SessionConfig::new(Some("admin"), Some(&V15_PASSWORD))
                .with_privilege(PrivilegeLevel::User),
        )
        .unwrap();
        let mut req = Request::new(
            CloseSession::by_id(own_id).into(),
            RequestTargetAddress::Bmc(LogicalUnit::Zero),
        );
        rmcp.send(&mut req).unwrap();
        let drop_start = Instant::now();
        drop(rmcp);
        assert!(drop_start.elapsed() < Duration::from_millis(100));
        server.join().unwrap();
    }
}
