use std::{
    net::{SocketAddr, UdpSocket},
    thread,
    time::{Duration, Instant},
};

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

use super::{
    checksum::Checksum, v1_5, ActivationError, CipherSuite, CipherSuiteListError,
    CipherSuitePolicy, CloseSessionError, CryptoProvider, DeactivationError, IpmiConnection,
    OpenSessionResponseErrorStatusCode, ParseSessionResponseError, PrivilegeLevel, Rmcp,
    RmcpHeader, RmcpIpmiError, RmcpIpmiSendError, SessionConfig, SetSessionPrivilegeLevelError,
    V2_0ActivationError, ValidateSessionResponseError,
};
use crate::{
    app::{ColdReset, GetDeviceId, WarmReset},
    connection::{CompletionErrorCode, LogicalUnit, Message, Request, RequestTargetAddress},
    Ipmi, IpmiError,
};

const PASSWORD: &[u8] = b"test-password-not-kg";
const KG: &[u8] = b"distinct-test-kg-key";
const USERNAME: &str = "ALICE";
const BMC_ID: [u8; 4] = 0x55667788u32.to_le_bytes();
const BMC_RANDOM: [u8; 16] = [0x33; 16];
const BMC_GUID: [u8; 16] = [0x44; 16];
const THREE: &[u8] = &[0xc0, 3, 1, 1, 1];
const SEVENTEEN: &[u8] = &[0xc0, 17, 3, 4, 1];

#[derive(Clone, Copy, PartialEq)]
enum OpenReply {
    Valid,
    WrongPrivilege,
    WrongAlgorithm,
    WrongSuite,
    RejectSuite,
}

fn mac(suite: CipherSuite, key: &[u8], input: &[u8]) -> Vec<u8> {
    match suite {
        CipherSuite::Id3 => {
            let mut hmac = Hmac::<Sha1>::new_from_slice(key).unwrap();
            hmac.update(input);
            hmac.finalize().into_bytes().to_vec()
        }
        CipherSuite::Id17 => {
            let mut hmac = Hmac::<Sha256>::new_from_slice(key).unwrap();
            hmac.update(input);
            hmac.finalize().into_bytes().to_vec()
        }
        _ => unreachable!(),
    }
}

fn recv(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut data = [0u8; 1024];
    let (len, peer) = socket.recv_from(&mut data).unwrap();
    (data[..len].to_vec(), peer)
}

fn send_ipmi(socket: &UdpSocket, peer: SocketAddr, request: &[u8], body: &[u8], cc: u8) {
    let request = v1_5::Message::from_data(None, &request[4..]).unwrap();
    let q = &request.payload;
    let mut payload = vec![q[3], q[1] | 0x04, 0, q[0], q[4], q[5], cc];
    payload[2] = Checksum::from_iter(payload[..2].iter().copied());
    payload.extend_from_slice(body);
    payload.push(Checksum::from_iter(payload[3..].iter().copied()));
    let reply = v1_5::Message {
        auth_type: crate::app::auth::AuthType::None,
        session_sequence_number: 0,
        session_id: 0,
        payload,
    };
    let wire = RmcpHeader::new_ipmi()
        .write(|buffer| reply.write_data(None, buffer))
        .unwrap();
    socket.send_to(&wire, peer).unwrap();
}

fn send_handshake(socket: &UdpSocket, peer: SocketAddr, ty: u8, payload: &[u8]) {
    let mut wire = vec![6, 0, 0xff, 7, 6, ty];
    wire.extend_from_slice(&[0; 8]);
    wire.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    wire.extend_from_slice(payload);
    socket.send_to(&wire, peer).unwrap();
}

fn ensure_no_fallback(socket: &UdpSocket) {
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(
        socket.recv_from(&mut [0u8; 1024]).is_err(),
        "unexpected handshake continuation or fallback"
    );
}

fn recv_secure_ipmi(
    socket: &UdpSocket,
    suite: CipherSuite,
    bmc_id: &[u8; 4],
    k1: &[u8],
    aes_key: &[u8; 16],
    expected_seq: u32,
) -> (Vec<u8>, SocketAddr) {
    let (authenticated, peer) = recv(socket);
    assert_eq!(&authenticated[..6], &[6, 0, 0xff, 7, 6, 0xc0]);
    assert_eq!(&authenticated[6..10], bmc_id);
    assert_eq!(&authenticated[10..14], &expected_seq.to_le_bytes());
    let tag_len = if suite == CipherSuite::Id3 { 12 } else { 16 };
    let tag_start = authenticated.len() - tag_len;
    assert_eq!(
        &authenticated[tag_start..],
        &mac(suite, k1, &authenticated[4..tag_start])[..tag_len]
    );
    let payload_len = u16::from_le_bytes(authenticated[14..16].try_into().unwrap()) as usize;
    let iv: [u8; 16] = authenticated[16..32].try_into().unwrap();
    let mut ciphertext = authenticated[32..16 + payload_len].to_vec();
    let decrypted = cbc::Decryptor::<aes::Aes128>::new(&(*aes_key).into(), &iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut ciphertext)
        .unwrap();
    let pad_len = *decrypted.last().unwrap() as usize;
    let msg_end = decrypted.len() - pad_len - 1;
    (decrypted[..msg_end].to_vec(), peer)
}

#[allow(clippy::too_many_arguments)]
fn send_secure_ipmi(
    socket: &UdpSocket,
    peer: SocketAddr,
    suite: CipherSuite,
    console_id: &[u8; 4],
    k1: &[u8],
    aes_key: &[u8; 16],
    session_seq: u32,
    request_ipmb: &[u8],
    cc: u8,
    body: &[u8],
) {
    let mut plaintext = vec![
        request_ipmb[3],
        request_ipmb[1] + 4,
        0,
        request_ipmb[0],
        request_ipmb[4],
        request_ipmb[5],
        cc,
    ];
    plaintext[2] = Checksum::from_iter(plaintext[..2].iter().copied());
    plaintext.extend_from_slice(body);
    plaintext.push(Checksum::from_iter(plaintext[3..].iter().copied()));
    let pad_len = (16 - (plaintext.len() + 1) % 16) % 16;
    for pad_byte in 1..=pad_len as u8 {
        plaintext.push(pad_byte);
    }
    plaintext.push(pad_len as u8);
    let block_len = plaintext.len();

    let reply_iv: [u8; 16] = core::array::from_fn(|i| (0x70 + session_seq as usize + i) as u8);
    cbc::Encryptor::<aes::Aes128>::new(&(*aes_key).into(), &reply_iv.into())
        .encrypt_padded_mut::<NoPadding>(&mut plaintext, block_len)
        .unwrap();
    let mut reply = vec![6, 0, 0xff, 7, 6, 0xc0];
    reply.extend_from_slice(console_id);
    reply.extend_from_slice(&session_seq.to_le_bytes());
    reply.extend_from_slice(&((16 + plaintext.len()) as u16).to_le_bytes());
    reply.extend_from_slice(&reply_iv);
    reply.extend_from_slice(&plaintext);
    let integrity_pad_len = (4 - (reply.len() - 4 + 2) % 4) % 4;
    reply.extend(std::iter::repeat_n(0xff, integrity_pad_len));
    reply.extend_from_slice(&[integrity_pad_len as u8, 7]);
    let tag_len = if suite == CipherSuite::Id3 { 12 } else { 16 };
    reply.extend_from_slice(&mac(suite, k1, &reply[4..])[..tag_len]);
    socket.send_to(&reply, peer).unwrap();
}

fn mock_bmc(
    socket: UdpSocket,
    records: Option<Vec<u8>>,
    probe_error: bool,
    privilege: PrivilegeLevel,
    suite: Option<CipherSuite>,
    reply: OpenReply,
) {
    let (ping, peer) = recv(&socket);
    assert_eq!(&ping[..4], &[6, 0, 0xff, 6]);
    let mut pong = vec![6, 0, 0xff, 6, 0, 0, 0x11, 0xbe, 0x40, ping[9], 0, 16];
    pong.extend_from_slice(&[0; 8]);
    pong.push(0x80);
    pong.extend_from_slice(&[0; 7]);
    socket.send_to(&pong, peer).unwrap();

    let (caps, peer) = recv(&socket);
    let req = v1_5::Message::from_data(None, &caps[4..]).unwrap();
    assert_eq!(req.payload[5], 0x38);
    assert_eq!(&req.payload[6..8], &[0x8e, u8::from(privilege)]);
    send_ipmi(&socket, peer, &caps, &[0x0e, 0x80, 0, 0x02, 0, 0, 0, 0], 0);

    if let Some(records) = records {
        for (index, page) in records.chunks(16).enumerate() {
            let (probe, peer) = recv(&socket);
            let req = v1_5::Message::from_data(None, &probe[4..]).unwrap();
            assert_eq!(req.payload[5], 0x54);
            assert_eq!(req.payload[4] >> 2, index as u8);
            assert_eq!(&req.payload[6..9], &[0x0e, 0, 0x80 | index as u8]);
            if probe_error {
                send_ipmi(&socket, peer, &probe, &[], 0xc1);
                ensure_no_fallback(&socket);
                return;
            }
            let mut response = vec![1];
            response.extend_from_slice(page);
            send_ipmi(&socket, peer, &probe, &response, 0);
        }
        if records.is_empty() || (records.len() % 16 == 0 && records.len() < 1024) {
            let (probe, peer) = recv(&socket);
            let req = v1_5::Message::from_data(None, &probe[4..]).unwrap();
            assert_eq!(req.payload[5], 0x54);
            assert_eq!(req.payload[4] >> 2, (records.len() / 16) as u8);
            assert_eq!(
                &req.payload[6..9],
                &[0x0e, 0, 0x80 | (records.len() / 16) as u8]
            );
            send_ipmi(&socket, peer, &probe, &[1], 0);
        }
    }
    let Some(suite) = suite else {
        ensure_no_fallback(&socket);
        return;
    };
    let (open, peer) = recv(&socket);
    assert_eq!(&open[..6], &[6, 0, 0xff, 7, 6, 0x10]);
    assert_eq!(open[17], u8::from(privilege));
    let [auth, integrity, confidentiality] = suite.into_suite();
    assert_eq!(
        [open[28], open[36], open[44]],
        [auth, integrity, confidentiality]
    );
    if reply == OpenReply::RejectSuite {
        send_handshake(&socket, peer, 0x11, &[open[16], 0x11]);
        ensure_no_fallback(&socket);
        return;
    }
    let console_id: [u8; 4] = open[20..24].try_into().unwrap();
    let mut open_response = vec![open[16], 0, u8::from(privilege), 0];
    open_response.extend_from_slice(&console_id);
    open_response.extend_from_slice(&BMC_ID);
    open_response.extend_from_slice(&open[24..48]);
    if reply == OpenReply::WrongPrivilege {
        open_response[2] = u8::from(PrivilegeLevel::Administrator);
    } else if reply == OpenReply::WrongAlgorithm {
        open_response[16] = 0;
    } else if reply == OpenReply::WrongSuite {
        let other = if suite == CipherSuite::Id17 {
            CipherSuite::Id3
        } else {
            CipherSuite::Id17
        };
        let algorithms = other.into_suite();
        for (index, algorithm) in algorithms.into_iter().enumerate() {
            open_response[16 + index * 8] = algorithm;
        }
    }
    send_handshake(&socket, peer, 0x11, &open_response);
    if reply != OpenReply::Valid {
        ensure_no_fallback(&socket);
        return;
    }

    let (rakp1, peer) = recv(&socket);
    assert_eq!(rakp1[5], 0x12);
    let rakp1 = &rakp1[16..];
    assert_eq!(rakp1[24], u8::from(privilege));
    assert_eq!(&rakp1[28..], USERNAME.as_bytes());
    let console_random = &rakp1[8..24];
    let role = &rakp1[24..25];
    let user_len_and_name = &rakp1[27..];
    let mut key_exchange_input = Vec::new();
    key_exchange_input.extend_from_slice(&console_id);
    key_exchange_input.extend_from_slice(&BMC_ID);
    key_exchange_input.extend_from_slice(console_random);
    key_exchange_input.extend_from_slice(&BMC_RANDOM);
    key_exchange_input.extend_from_slice(&BMC_GUID);
    key_exchange_input.extend_from_slice(role);
    key_exchange_input.extend_from_slice(user_len_and_name);
    let mut rakp2 = vec![rakp1[0], 0, 0, 0];
    rakp2.extend_from_slice(&console_id);
    rakp2.extend_from_slice(&BMC_RANDOM);
    rakp2.extend_from_slice(&BMC_GUID);
    rakp2.extend_from_slice(&mac(suite, PASSWORD, &key_exchange_input));
    send_handshake(&socket, peer, 0x13, &rakp2);

    let (rakp3, peer) = recv(&socket);
    assert_eq!(rakp3[5], 0x14);
    let rakp3 = &rakp3[16..];
    assert_eq!(&rakp3[4..8], &BMC_ID);
    let mut rakp3_input = Vec::new();
    rakp3_input.extend_from_slice(&BMC_RANDOM);
    rakp3_input.extend_from_slice(&console_id);
    rakp3_input.extend_from_slice(role);
    rakp3_input.extend_from_slice(user_len_and_name);
    assert_eq!(&rakp3[8..], mac(suite, PASSWORD, &rakp3_input));

    let mut sik_input = Vec::new();
    sik_input.extend_from_slice(console_random);
    sik_input.extend_from_slice(&BMC_RANDOM);
    sik_input.extend_from_slice(role);
    sik_input.extend_from_slice(user_len_and_name);
    let sik = mac(suite, KG, &sik_input);
    let mut rakp4_input = Vec::new();
    rakp4_input.extend_from_slice(console_random);
    rakp4_input.extend_from_slice(&BMC_ID);
    rakp4_input.extend_from_slice(&BMC_GUID);
    let mut rakp4 = vec![rakp3[0], 0, 0, 0];
    rakp4.extend_from_slice(&console_id);
    rakp4.extend_from_slice(
        &mac(suite, &sik, &rakp4_input)[..if suite == CipherSuite::Id3 { 12 } else { 16 }],
    );
    send_handshake(&socket, peer, 0x15, &rakp4);

    let k1 = mac(suite, &sik, &[1; 20]);
    let k2 = mac(suite, &sik, &[2; 20]);
    let aes_key: [u8; 16] = k2[..16].try_into().unwrap();
    let mut next_seq = 1u32;
    if u8::from(privilege) > u8::from(PrivilegeLevel::User) {
        let (set_priv, peer) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, next_seq);
        assert_eq!(set_priv[5], 0x3b);
        assert_eq!(&set_priv[6..7], &[u8::from(privilege)]);
        send_secure_ipmi(
            &socket,
            peer,
            suite,
            &console_id,
            &k1,
            &aes_key,
            next_seq,
            &set_priv,
            0,
            &[u8::from(privilege)],
        );
        next_seq += 1;
    }

    let (cmd_req, _) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, next_seq);
    assert_eq!(cmd_req[5], 0x01);
    assert_eq!(&cmd_req[6..7], &[0xa5]);
}

fn exercise(
    provider: CryptoProvider,
    policy: CipherSuitePolicy,
    records: Option<Vec<u8>>,
    probe_error: bool,
    privilege: PrivilegeLevel,
    suite: Option<CipherSuite>,
    reply: OpenReply,
) -> Result<(), ActivationError> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server =
        thread::spawn(move || mock_bmc(socket, records, probe_error, privilege, suite, reply));
    let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
    let result = rmcp.activate_with_session_config(
        SessionConfig::new(Some(USERNAME), Some(PASSWORD))
            .with_kg(KG)
            .with_privilege(privilege)
            .with_provider(provider)
            .with_cipher_suite_policy(policy),
    );
    if result.is_ok() {
        assert!(rmcp.is_rmcp_plus());
        assert_eq!(rmcp.active_privilege(), Some(privilege));
        let mut request = Request::new(
            Message::new_raw(6, 1, vec![0xa5]),
            RequestTargetAddress::Bmc(LogicalUnit::Zero),
        );
        rmcp.send(&mut request).unwrap();
    } else {
        assert!(!rmcp.is_active());
    }
    server.join().unwrap();
    result
}

#[test]
fn best_available_supports_full_64_page_lists_and_rejects_truncation_at_byte_1024() {
    // 1. 1008-byte list (63 full pages ending in Suite 17 + empty page 0x3F).
    let mut records_1008 = Vec::with_capacity(1008);
    for id in 0..121u8 {
        records_1008.extend_from_slice(&[0xc1, id, 0x47, 0x1a, 0x00, 0x03, 0x44, 0x81]);
    }
    for _ in 0..7 {
        records_1008.extend_from_slice(THREE);
    }
    records_1008.extend_from_slice(SEVENTEEN);
    assert_eq!(records_1008.len(), 1008);

    // 2. 1024-byte list (64 full pages 0x00..=0x3F ending on a complete Suite 17 record).
    let mut records_1024 = Vec::with_capacity(1024);
    for id in 0..123u8 {
        records_1024.extend_from_slice(&[0xc1, id, 0x47, 0x1a, 0x00, 0x03, 0x44, 0x81]);
    }
    for _ in 0..7 {
        records_1024.extend_from_slice(THREE);
    }
    records_1024.extend_from_slice(SEVENTEEN);
    assert_eq!(records_1024.len(), 1024);

    // 3. 1024-byte list truncated mid-record at byte 1024.
    let mut truncated_1024 = Vec::with_capacity(1024);
    for _ in 0..204 {
        truncated_1024.extend_from_slice(THREE);
    }
    truncated_1024.extend_from_slice(&[0xc0, 17, 0x03, 0x44]);
    assert_eq!(truncated_1024.len(), 1024);

    for &provider in CryptoProvider::enabled_for_tests() {
        assert!(exercise(
            provider,
            CipherSuitePolicy::BestAvailable,
            Some(records_1008.clone()),
            false,
            PrivilegeLevel::User,
            Some(CipherSuite::Id17),
            OpenReply::Valid,
        )
        .is_ok());

        assert!(exercise(
            provider,
            CipherSuitePolicy::BestAvailable,
            Some(records_1024.clone()),
            false,
            PrivilegeLevel::User,
            Some(CipherSuite::Id17),
            OpenReply::Valid,
        )
        .is_ok());

        let truncated = exercise(
            provider,
            CipherSuitePolicy::BestAvailable,
            Some(truncated_1024.clone()),
            false,
            PrivilegeLevel::User,
            None,
            OpenReply::Valid,
        );
        assert!(
            matches!(
                truncated,
                Err(ActivationError::InvalidCipherSuiteList(
                    CipherSuiteListError::IncompleteRecord
                ))
            ),
            "expected IncompleteRecord for 1024-byte mid-record truncation, got {truncated:?}"
        );
    }
}

#[test]
fn best_available_prefers_17_then_3_with_distinct_kg_and_non_admin_roles() {
    let records = [THREE, SEVENTEEN, THREE, SEVENTEEN].concat();
    assert_eq!(records.len(), 20);
    for &provider in CryptoProvider::enabled_for_tests() {
        assert!(exercise(
            provider,
            CipherSuitePolicy::BestAvailable,
            Some(records.clone()),
            false,
            PrivilegeLevel::User,
            Some(CipherSuite::Id17),
            OpenReply::Valid,
        )
        .is_ok());
        assert!(exercise(
            provider,
            CipherSuitePolicy::BestAvailable,
            Some(THREE.to_vec()),
            false,
            PrivilegeLevel::Operator,
            Some(CipherSuite::Id3),
            OpenReply::Valid,
        )
        .is_ok());
    }
}

#[test]
fn exact_suite_and_privilege_do_not_query_or_downgrade() {
    for &provider in CryptoProvider::enabled_for_tests() {
        assert!(exercise(
            provider,
            CipherSuitePolicy::Exact(CipherSuite::Id3),
            None,
            false,
            PrivilegeLevel::User,
            Some(CipherSuite::Id3),
            OpenReply::Valid,
        )
        .is_ok());
    }
    let mut rmcp = Rmcp::new("127.0.0.1:1", Duration::from_secs(1)).unwrap();
    assert!(matches!(
        rmcp.activate_with_session_config(
            SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                .with_cipher_suite_policy(CipherSuitePolicy::Exact(CipherSuite::Id16))
        ),
        Err(ActivationError::UnsupportedCipherSuite(CipherSuite::Id16))
    ));
}

#[test]
fn best_available_fails_closed_on_unavailable_or_invalid_discovery() {
    for &provider in CryptoProvider::enabled_for_tests() {
        for (records, probe_error, expected) in [
            (SEVENTEEN.to_vec(), true, "probe"),
            (vec![0xc0, 1, 1, 0, 0], false, "unsupported"),
            (vec![0xc0, 17, 1, 4, 1], false, "mismatch"),
            (vec![0xc0, 17, 0x43, 0x44, 0x81], false, "mistagged"),
            (vec![0xc0, 3, 1], false, "truncated"),
        ] {
            let result = exercise(
                provider,
                CipherSuitePolicy::BestAvailable,
                Some(records),
                probe_error,
                PrivilegeLevel::User,
                None,
                OpenReply::Valid,
            );
            assert!(
                match expected {
                    "probe" => matches!(result, Err(ActivationError::GetChannelCipherSuites(_))),
                    "unsupported" => matches!(result, Err(ActivationError::NoSupportedCipherSuite)),
                    "mismatch" => matches!(
                        result,
                        Err(ActivationError::InvalidCipherSuiteList(
                            CipherSuiteListError::MismatchedAlgorithms(CipherSuite::Id17)
                        ))
                    ),
                    "mistagged" => matches!(
                        result,
                        Err(ActivationError::InvalidCipherSuiteList(
                            CipherSuiteListError::InvalidAlgorithmTag {
                                offset: 2,
                                byte: 0x43,
                            }
                        ))
                    ),
                    _ => matches!(
                        result,
                        Err(ActivationError::InvalidCipherSuiteList(
                            CipherSuiteListError::IncompleteRecord
                        ))
                    ),
                },
                "unexpected activation result: {result:?}"
            );
        }
    }
}

#[test]
fn peer_privilege_and_algorithm_substitution_rejected_before_rakp() {
    for &provider in CryptoProvider::enabled_for_tests() {
        for reply in [
            OpenReply::WrongPrivilege,
            OpenReply::WrongAlgorithm,
            OpenReply::WrongSuite,
        ] {
            let result = exercise(
                provider,
                CipherSuitePolicy::BestAvailable,
                Some([THREE, SEVENTEEN].concat()),
                false,
                PrivilegeLevel::User,
                Some(CipherSuite::Id17),
                reply,
            );
            assert!(
                matches!(
                    (reply, result),
                    (
                        OpenReply::WrongPrivilege,
                        Err(ActivationError::V2_0(
                            V2_0ActivationError::OpenSessionResponseValidate(
                                ValidateSessionResponseError::PrivilegeLevelMismatch
                            )
                        ))
                    ) | (
                        OpenReply::WrongAlgorithm | OpenReply::WrongSuite,
                        Err(ActivationError::V2_0(
                            V2_0ActivationError::OpenSessionResponseValidate(
                                ValidateSessionResponseError::NegotiatedCipherSuiteMismatch { .. }
                            )
                        ))
                    )
                ),
                "peer substitution must be rejected"
            );
        }
    }
}

#[test]
fn rejected_preferred_suite_never_retries_suite_three() {
    for &provider in CryptoProvider::enabled_for_tests() {
        let result = exercise(
            provider,
            CipherSuitePolicy::BestAvailable,
            Some([THREE, SEVENTEEN].concat()),
            false,
            PrivilegeLevel::Operator,
            Some(CipherSuite::Id17),
            OpenReply::RejectSuite,
        );
        assert!(matches!(
            result,
            Err(ActivationError::V2_0(
                V2_0ActivationError::OpenSessionResponseParse(
                    ParseSessionResponseError::HaveErrorCode(Ok(
                        OpenSessionResponseErrorStatusCode::NoMatchingCipherSuite
                    ))
                )
            ))
        ));
    }
}

#[test]
fn session_config_debug_redacts_both_secrets() {
    let config = SessionConfig::new(Some(USERNAME), Some(PASSWORD)).with_kg(KG);
    let debug = format!("{config:?}");
    assert!(!debug.contains(std::str::from_utf8(PASSWORD).unwrap()));
    assert!(!debug.contains(std::str::from_utf8(KG).unwrap()));
    assert!(debug.contains("<redacted>"));
}

fn serve_handshake(
    socket: &UdpSocket,
    bmc_id: [u8; 4],
    privilege: PrivilegeLevel,
    suite: CipherSuite,
) -> ([u8; 4], Vec<u8>, [u8; 16], SocketAddr) {
    let (ping, peer) = recv(socket);
    assert_eq!(&ping[..4], &[6, 0, 0xff, 6]);
    let mut pong = vec![6, 0, 0xff, 6, 0, 0, 0x11, 0xbe, 0x40, ping[9], 0, 16];
    pong.extend_from_slice(&[0; 8]);
    pong.push(0x80);
    pong.extend_from_slice(&[0; 7]);
    socket.send_to(&pong, peer).unwrap();

    let (caps, peer) = recv(socket);
    let req = v1_5::Message::from_data(None, &caps[4..]).unwrap();
    assert_eq!(req.payload[5], 0x38);
    send_ipmi(socket, peer, &caps, &[0x0e, 0x80, 0, 0x02, 0, 0, 0, 0], 0);

    let (open, peer) = recv(socket);
    assert_eq!(&open[..6], &[6, 0, 0xff, 7, 6, 0x10]);
    let console_id: [u8; 4] = open[20..24].try_into().unwrap();
    let mut open_response = vec![open[16], 0, u8::from(privilege), 0];
    open_response.extend_from_slice(&console_id);
    open_response.extend_from_slice(&bmc_id);
    open_response.extend_from_slice(&open[24..48]);
    send_handshake(socket, peer, 0x11, &open_response);

    let (rakp1, peer) = recv(socket);
    let rakp1 = &rakp1[16..];
    let console_random = &rakp1[8..24];
    let role = &rakp1[24..25];
    let user_len_and_name = &rakp1[27..];
    let mut key_exchange_input = Vec::new();
    key_exchange_input.extend_from_slice(&console_id);
    key_exchange_input.extend_from_slice(&bmc_id);
    key_exchange_input.extend_from_slice(console_random);
    key_exchange_input.extend_from_slice(&BMC_RANDOM);
    key_exchange_input.extend_from_slice(&BMC_GUID);
    key_exchange_input.extend_from_slice(role);
    key_exchange_input.extend_from_slice(user_len_and_name);
    let mut rakp2 = vec![rakp1[0], 0, 0, 0];
    rakp2.extend_from_slice(&console_id);
    rakp2.extend_from_slice(&BMC_RANDOM);
    rakp2.extend_from_slice(&BMC_GUID);
    rakp2.extend_from_slice(&mac(suite, PASSWORD, &key_exchange_input));
    send_handshake(socket, peer, 0x13, &rakp2);

    let (rakp3, peer) = recv(socket);
    let rakp3 = &rakp3[16..];
    let mut sik_input = Vec::new();
    sik_input.extend_from_slice(console_random);
    sik_input.extend_from_slice(&BMC_RANDOM);
    sik_input.extend_from_slice(role);
    sik_input.extend_from_slice(user_len_and_name);
    let sik = mac(suite, KG, &sik_input);
    let mut rakp4_input = Vec::new();
    rakp4_input.extend_from_slice(console_random);
    rakp4_input.extend_from_slice(&bmc_id);
    rakp4_input.extend_from_slice(&BMC_GUID);
    let mut rakp4 = vec![rakp3[0], 0, 0, 0];
    rakp4.extend_from_slice(&console_id);
    rakp4.extend_from_slice(
        &mac(suite, &sik, &rakp4_input)[..if suite == CipherSuite::Id3 { 12 } else { 16 }],
    );
    send_handshake(socket, peer, 0x15, &rakp4);

    let k1 = mac(suite, &sik, &[1; 20]);
    let k2 = mac(suite, &sik, &[2; 20]);
    let aes_key: [u8; 16] = k2[..16].try_into().unwrap();
    (console_id, k1, aes_key, peer)
}

#[test]
fn privilege_elevation_failures_and_mismatch_close_opened_rmcp_plus_session() {
    #[derive(Clone, Copy)]
    enum Outcome {
        Reject(u8),
        EchoLower,
    }

    for &provider in CryptoProvider::enabled_for_tests() {
        for suite in [CipherSuite::Id3, CipherSuite::Id17] {
            for outcome in [
                Outcome::Reject(0x80),
                Outcome::Reject(0x81),
                Outcome::Reject(0xd4),
                Outcome::EchoLower,
            ] {
                let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let address = socket.local_addr().unwrap();
                let server = thread::spawn(move || {
                    let (console_id, k1, aes_key, _) =
                        serve_handshake(&socket, BMC_ID, PrivilegeLevel::Administrator, suite);
                    let (set_priv, peer) =
                        recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                    assert_eq!(set_priv[5], 0x3b);
                    assert_eq!(&set_priv[6..7], &[4]);
                    match outcome {
                        Outcome::Reject(cc) => send_secure_ipmi(
                            &socket,
                            peer,
                            suite,
                            &console_id,
                            &k1,
                            &aes_key,
                            1,
                            &set_priv,
                            cc,
                            &[],
                        ),
                        Outcome::EchoLower => send_secure_ipmi(
                            &socket,
                            peer,
                            suite,
                            &console_id,
                            &k1,
                            &aes_key,
                            1,
                            &set_priv,
                            0,
                            &[u8::from(PrivilegeLevel::User)],
                        ),
                    }
                    let (close_req, peer) =
                        recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 2);
                    assert_eq!(close_req[5], 0x3c);
                    assert_eq!(&close_req[6..10], &BMC_ID);
                    send_secure_ipmi(
                        &socket,
                        peer,
                        suite,
                        &console_id,
                        &k1,
                        &aes_key,
                        2,
                        &close_req,
                        0,
                        &[],
                    );
                    ensure_no_fallback(&socket);
                });

                let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
                let result = rmcp.activate_with_session_config(
                    SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                        .with_kg(KG)
                        .with_privilege(PrivilegeLevel::Administrator)
                        .with_provider(provider)
                        .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
                );
                assert!(!rmcp.is_active());
                assert_eq!(rmcp.active_privilege(), None);
                match outcome {
                    Outcome::Reject(0x80) => assert!(matches!(
                        result,
                        Err(ActivationError::SetSessionPrivilegeLevel(
                            IpmiError::Command {
                                error: SetSessionPrivilegeLevelError::LevelNotAvailableForUser,
                                ..
                            }
                        ))
                    )),
                    Outcome::Reject(0x81) => assert!(matches!(
                        result,
                        Err(ActivationError::SetSessionPrivilegeLevel(
                            IpmiError::Command {
                                error: SetSessionPrivilegeLevelError::ExceedsPrivilegeLimit,
                                ..
                            }
                        ))
                    )),
                    Outcome::Reject(0xd4) => assert!(matches!(
                        result,
                        Err(ActivationError::SetSessionPrivilegeLevel(
                            IpmiError::Failed {
                                completion_code: CompletionErrorCode::InsufficientPrivilege,
                                ..
                            }
                        ))
                    )),
                    Outcome::Reject(_) => unreachable!(),
                    Outcome::EchoLower => assert!(matches!(
                        result,
                        Err(ActivationError::SessionPrivilegeLevelMismatch {
                            requested: PrivilegeLevel::Administrator,
                            active: PrivilegeLevel::User,
                        })
                    )),
                }
                drop(rmcp);
                server.join().unwrap();
            }
        }
    }
}

#[test]
fn rmcp_plus_deactivate_reactivate_drop_and_bmc_reset_lifecycle() {
    for &provider in CryptoProvider::enabled_for_tests() {
        for suite in [CipherSuite::Id3, CipherSuite::Id17] {
            // 1. Explicit Ipmi::<Rmcp>::deactivate succeeds, clears state, and second call returns NotActive.
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::Administrator, suite);
                let (set_priv, peer) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(set_priv[5], 0x3b);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    1,
                    &set_priv,
                    0,
                    &[4],
                );
                let (close_req, peer) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 2);
                assert_eq!(close_req[5], 0x3c);
                assert_eq!(&close_req[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    2,
                    &close_req,
                    0,
                    &[],
                );
                ensure_no_fallback(&socket);
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
            )
            .unwrap();
            let mut ipmi = Ipmi::new(rmcp);
            assert_eq!(ipmi.active_privilege(), Some(PrivilegeLevel::Administrator));
            ipmi.deactivate().unwrap();
            assert_eq!(ipmi.active_privilege(), None);
            assert!(matches!(ipmi.close(), Err(DeactivationError::NotActive)));
            drop(ipmi);
            server.join().unwrap();

            // 2. BMC rejecting CloseSession (0x87) returns Err and still clears local state; Drop sends nothing.
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (close_req, peer) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(close_req[5], 0x3c);
                assert_eq!(&close_req[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    1,
                    &close_req,
                    0x87,
                    &[],
                );
                ensure_no_fallback(&socket);
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_privilege(PrivilegeLevel::User)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
            )
            .unwrap();
            assert!(matches!(
                rmcp.deactivate(),
                Err(DeactivationError::CloseSession(IpmiError::Command {
                    error: CloseSessionError::InvalidSessionId,
                    ..
                }))
            ));
            assert!(!rmcp.is_active());
            drop(rmcp);
            server.join().unwrap();

            // 3. Reactivating an active Rmcp closes the first session, and Drop closes the second session.
            let second_id = 0x11223344u32.to_le_bytes();
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id_1, k1_1, aes_1, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (close_1, peer_1) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1_1, &aes_1, 1);
                assert_eq!(close_1[5], 0x3c);
                assert_eq!(&close_1[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer_1,
                    suite,
                    &console_id_1,
                    &k1_1,
                    &aes_1,
                    1,
                    &close_1,
                    0,
                    &[],
                );

                let (console_id_2, k1_2, aes_2, _) =
                    serve_handshake(&socket, second_id, PrivilegeLevel::User, suite);
                let (close_2, peer_2) =
                    recv_secure_ipmi(&socket, suite, &second_id, &k1_2, &aes_2, 1);
                assert_eq!(close_2[5], 0x3c);
                assert_eq!(&close_2[6..10], &second_id);
                send_secure_ipmi(
                    &socket,
                    peer_2,
                    suite,
                    &console_id_2,
                    &k1_2,
                    &aes_2,
                    1,
                    &close_2,
                    0,
                    &[],
                );
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            for _ in 0..2 {
                rmcp.activate_with_session_config(
                    SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                        .with_kg(KG)
                        .with_privilege(PrivilegeLevel::User)
                        .with_provider(provider)
                        .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
                )
                .unwrap();
            }
            drop(rmcp);
            server.join().unwrap();

            // 4. ColdReset (0x02) and WarmReset (0x03) mark the session unhealthy so Drop skips CloseSession.
            for reset_cmd in [0x02u8, 0x03u8] {
                let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let address = socket.local_addr().unwrap();
                let server = thread::spawn(move || {
                    let (console_id, k1, aes_key, _) =
                        serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                    let (reset_req, peer) =
                        recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                    assert_eq!(reset_req[5], reset_cmd);
                    send_secure_ipmi(
                        &socket,
                        peer,
                        suite,
                        &console_id,
                        &k1,
                        &aes_key,
                        1,
                        &reset_req,
                        0,
                        &[],
                    );
                    ensure_no_fallback(&socket);
                });
                let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
                rmcp.activate_with_session_config(
                    SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                        .with_kg(KG)
                        .with_privilege(PrivilegeLevel::User)
                        .with_provider(provider)
                        .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
                )
                .unwrap();
                if reset_cmd == 0x02 {
                    Ipmi::new(&mut rmcp).send_recv(ColdReset).unwrap();
                } else {
                    Ipmi::new(&mut rmcp).send_recv(WarmReset).unwrap();
                }
                let drop_start = Instant::now();
                drop(rmcp);
                assert!(drop_start.elapsed() < Duration::from_millis(100));
                server.join().unwrap();
            }
        }
    }
}

#[test]
fn rmcp_plus_exhausted_budget_cancelled_token_and_cold_reset_deactivate() {
    let device_id_body = [
        0x20u8, 0x01, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    for &provider in CryptoProvider::enabled_for_tests() {
        for suite in [CipherSuite::Id3, CipherSuite::Id17] {
            // 1a. Exhaust Administrator session budget (62) to Some(0), leak SOL state, then deactivate().
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::Administrator, suite);
                let (set_priv, peer) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(set_priv[5], 0x3b);
                assert_eq!(set_priv[4] >> 2, 0);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    1,
                    &set_priv,
                    0,
                    &[4],
                );

                for i in 0..62u32 {
                    let (req, peer) =
                        recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 2 + i);
                    assert_eq!(req[5], 0x01);
                    assert_eq!(req[4] >> 2, (1 + i) as u8);
                    send_secure_ipmi(
                        &socket,
                        peer,
                        suite,
                        &console_id,
                        &k1,
                        &aes_key,
                        2 + i,
                        &req,
                        0,
                        &device_id_body,
                    );
                }

                let (close_req, peer) =
                    recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 64);
                assert_eq!(close_req[5], 0x3c);
                assert_eq!(close_req[4] >> 2, 63);
                assert_eq!(&close_req[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    64,
                    &close_req,
                    0,
                    &[],
                );
                ensure_no_fallback(&socket);
            });

            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
            )
            .unwrap();
            assert_eq!(rmcp.ipmb_sequence_budget(), Some(62));
            for _ in 0..62 {
                Ipmi::new(&mut rmcp).send_recv(GetDeviceId).unwrap();
            }
            assert_eq!(rmcp.ipmb_sequence_budget(), Some(0));
            assert!(matches!(
                Ipmi::new(&mut rmcp).send_recv(GetDeviceId),
                Err(IpmiError::Connection(RmcpIpmiError::Send(
                    RmcpIpmiSendError::IpmbSequenceExhausted
                )))
            ));
            if let Some(active) = &mut rmcp.active_state {
                if let super::internal::Active::V2_0(state) = active.state_mut() {
                    state.sol_open();
                }
            }
            rmcp.deactivate().unwrap();
            assert!(!rmcp.is_active());
            server.join().unwrap();

            // 1b. Exhaust User session budget (63) to Some(0), then reactivate and Drop using seq 63.
            let second_id = 0x11223344u32.to_le_bytes();
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                for sid in [BMC_ID, second_id] {
                    let (console_id, k1, aes_key, _) =
                        serve_handshake(&socket, sid, PrivilegeLevel::User, suite);
                    for i in 0..63u32 {
                        let (req, peer) =
                            recv_secure_ipmi(&socket, suite, &sid, &k1, &aes_key, 1 + i);
                        assert_eq!(req[5], 0x01);
                        assert_eq!(req[4] >> 2, i as u8);
                        send_secure_ipmi(
                            &socket,
                            peer,
                            suite,
                            &console_id,
                            &k1,
                            &aes_key,
                            1 + i,
                            &req,
                            0,
                            &device_id_body,
                        );
                    }
                    let (close_req, peer) =
                        recv_secure_ipmi(&socket, suite, &sid, &k1, &aes_key, 64);
                    assert_eq!(close_req[5], 0x3c);
                    assert_eq!(close_req[4] >> 2, 63);
                    assert_eq!(&close_req[6..10], &sid);
                    send_secure_ipmi(
                        &socket,
                        peer,
                        suite,
                        &console_id,
                        &k1,
                        &aes_key,
                        64,
                        &close_req,
                        0,
                        &[],
                    );
                }
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            for _ in 0..2 {
                rmcp.activate_with_session_config(
                    SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                        .with_kg(KG)
                        .with_privilege(PrivilegeLevel::User)
                        .with_provider(provider)
                        .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
                )
                .unwrap();
                assert_eq!(rmcp.ipmb_sequence_budget(), Some(63));
                for _ in 0..63 {
                    Ipmi::new(&mut rmcp).send_recv(GetDeviceId).unwrap();
                }
                assert_eq!(rmcp.ipmb_sequence_budget(), Some(0));
            }
            drop(rmcp);
            server.join().unwrap();

            // 2. Sticky cancelled CancellationToken still sends CloseSession on rmcp.deactivate().
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (close_req, peer) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(close_req[5], 0x3c);
                assert_eq!(&close_req[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    1,
                    &close_req,
                    0,
                    &[],
                );
                ensure_no_fallback(&socket);
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_privilege(PrivilegeLevel::User)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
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
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (reset_req, peer) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(reset_req[5], 0x02);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    1,
                    &reset_req,
                    0,
                    &[],
                );
                ensure_no_fallback(&socket);
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_privilege(PrivilegeLevel::User)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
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
    }
}

#[test]
fn rmcp_plus_direct_close_session_avoids_duplicate_drop_and_preserves_other_closes() {
    use super::{CloseSession, RmcpIpmiReceiveError};
    use std::num::{NonZeroU32, NonZeroU8};

    let own_id = NonZeroU32::new(u32::from_le_bytes(BMC_ID)).unwrap();
    let other_id = NonZeroU32::new(0x11223344).unwrap();

    for &provider in CryptoProvider::enabled_for_tests() {
        for suite in [CipherSuite::Id3, CipherSuite::Id17] {
            // 1. Direct CloseSession::by_id(own_id) returning cc == 0 clears active state,
            //    deactivate() returns NotActive, and Drop sends no second Close Session.
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (close_req, peer) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(close_req[5], 0x3c);
                assert_eq!(&close_req[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    1,
                    &close_req,
                    0,
                    &[],
                );
                ensure_no_fallback(&socket);
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_privilege(PrivilegeLevel::User)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
            )
            .unwrap();
            Ipmi::new(&mut rmcp)
                .send_recv(CloseSession::by_id(own_id))
                .unwrap();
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

            // 2. Direct CloseSession::by_id(own_id) timing out (ambiguous receive error)
            //    clears active state and Drop sends no duplicate Close Session.
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (_console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (close_req, _peer) =
                    recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(close_req[5], 0x3c);
                assert_eq!(&close_req[6..10], &BMC_ID);
                socket
                    .set_read_timeout(Some(Duration::from_millis(180)))
                    .unwrap();
                assert!(socket.recv_from(&mut [0u8; 1024]).is_err());
            });
            let mut rmcp = Rmcp::new(address, Duration::from_millis(80)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_privilege(PrivilegeLevel::User)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
            )
            .unwrap();
            assert!(matches!(
                Ipmi::new(&mut rmcp).send_recv(CloseSession::by_id(own_id)),
                Err(IpmiError::Connection(RmcpIpmiError::OutcomeUnknown(
                    RmcpIpmiReceiveError::Timeout
                )))
            ));
            assert!(!rmcp.is_active());
            let drop_start = Instant::now();
            drop(rmcp);
            assert!(drop_start.elapsed() < Duration::from_millis(100));
            server.join().unwrap();

            // 3. Direct CloseSession::by_id(own_id) rejected with 0x87 keeps session active.
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (first_close, peer) =
                    recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(first_close[5], 0x3c);
                assert_eq!(&first_close[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    1,
                    &first_close,
                    0x87,
                    &[],
                );

                let (second_close, peer) =
                    recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 2);
                assert_eq!(second_close[5], 0x3c);
                assert_eq!(&second_close[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    2,
                    &second_close,
                    0,
                    &[],
                );
                ensure_no_fallback(&socket);
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_privilege(PrivilegeLevel::User)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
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

            // 4. Direct CloseSession::by_id(other_id) and 5-byte CloseSession::by_handle
            //    keep the session active so deactivate() still closes own_id.
            for close_cmd in [
                CloseSession::by_id(other_id),
                CloseSession::by_handle(NonZeroU8::new(0x05).unwrap()),
            ] {
                let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let address = socket.local_addr().unwrap();
                let server = thread::spawn(move || {
                    let (console_id, k1, aes_key, _) =
                        serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                    let (other_close, peer) =
                        recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                    assert_eq!(other_close[5], 0x3c);
                    send_secure_ipmi(
                        &socket,
                        peer,
                        suite,
                        &console_id,
                        &k1,
                        &aes_key,
                        1,
                        &other_close,
                        0,
                        &[],
                    );

                    let (own_close, peer) =
                        recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 2);
                    assert_eq!(own_close[5], 0x3c);
                    assert_eq!(&own_close[6..10], &BMC_ID);
                    send_secure_ipmi(
                        &socket,
                        peer,
                        suite,
                        &console_id,
                        &k1,
                        &aes_key,
                        2,
                        &own_close,
                        0,
                        &[],
                    );
                    ensure_no_fallback(&socket);
                });
                let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
                rmcp.activate_with_session_config(
                    SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                        .with_kg(KG)
                        .with_privilege(PrivilegeLevel::User)
                        .with_provider(provider)
                        .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
                )
                .unwrap();
                Ipmi::new(&mut rmcp).send_recv(close_cmd).unwrap();
                assert!(rmcp.is_active());
                rmcp.deactivate().unwrap();
                assert!(!rmcp.is_active());
                server.join().unwrap();
            }

            // 5. Split send() + recv() on RMCP+: cc == 0, cc == 0x87, and send() + Drop.
            // 5a: cc == 0
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (close_req, peer) = recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(close_req[5], 0x3c);
                assert_eq!(&close_req[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    1,
                    &close_req,
                    0,
                    &[],
                );
                ensure_no_fallback(&socket);
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_privilege(PrivilegeLevel::User)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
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
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (first_close, peer) =
                    recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(first_close[5], 0x3c);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    1,
                    &first_close,
                    0x87,
                    &[],
                );
                let (second_close, peer) =
                    recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 2);
                assert_eq!(second_close[5], 0x3c);
                assert_eq!(&second_close[6..10], &BMC_ID);
                send_secure_ipmi(
                    &socket,
                    peer,
                    suite,
                    &console_id,
                    &k1,
                    &aes_key,
                    2,
                    &second_close,
                    0,
                    &[],
                );
                ensure_no_fallback(&socket);
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_privilege(PrivilegeLevel::User)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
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

            // 5c: send() without recv() followed by Drop sends no duplicate Close Session
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (_console_id, k1, aes_key, _) =
                    serve_handshake(&socket, BMC_ID, PrivilegeLevel::User, suite);
                let (close_req, _peer) =
                    recv_secure_ipmi(&socket, suite, &BMC_ID, &k1, &aes_key, 1);
                assert_eq!(close_req[5], 0x3c);
                assert_eq!(&close_req[6..10], &BMC_ID);
                ensure_no_fallback(&socket);
            });
            let mut rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            rmcp.activate_with_session_config(
                SessionConfig::new(Some(USERNAME), Some(PASSWORD))
                    .with_kg(KG)
                    .with_privilege(PrivilegeLevel::User)
                    .with_provider(provider)
                    .with_cipher_suite_policy(CipherSuitePolicy::Exact(suite)),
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
}
