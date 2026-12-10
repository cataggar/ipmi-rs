//! Unauthenticated pre-session RMCP channel discovery (IPMI v2.0 Revision 1.1, §13.18, §22.13, §22.15).

use crate::{
    app::auth::{
        ChannelAuthenticationCapabilities, ChannelCipherSuites, CipherSuitePayload,
        CipherSuiteRecord, CipherSuiteRecordError, GetChannelAuthenticationCapabilities,
        GetChannelCipherSuites, PrivilegeLevel,
    },
    connection::Channel,
    Ipmi, IpmiError,
};

use super::{v1_5, Rmcp, RmcpIpmiError};

/// Errors returned by unauthenticated pre-session RMCP discovery queries.
#[derive(Debug)]
pub enum PreSessionError {
    /// Binding or connecting the local UDP socket failed.
    BindSocket(std::io::Error),
    /// Get Channel Authentication Capabilities (App `0x38`) failed.
    GetChannelAuthenticationCapabilities(
        IpmiError<RmcpIpmiError, crate::connection::NotEnoughData>,
    ),
    /// Get Channel Cipher Suites (App `0x54`) failed.
    GetChannelCipherSuites(IpmiError<RmcpIpmiError, crate::app::auth::TooMuchData>),
    /// Advertised cipher-suite records were truncated or malformed.
    InvalidCipherSuiteRecords(CipherSuiteRecordError),
    /// Retained for compatibility; list index `0x3F` (64 full pages / `1024` bytes) is now
    /// accepted as the protocol maximum per IPMI v2.0 Revision 1.1 (§22.15, Table 22-17) when
    /// record parsing succeeds, and
    /// `InvalidCipherSuiteRecords(CipherSuiteRecordError::IncompleteRecord)` is returned if
    /// truncated at byte `1024`.
    IncompleteCipherSuiteList,
}

impl core::fmt::Display for PreSessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BindSocket(err) => write!(f, "failed to bind RMCP discovery socket: {err}"),
            Self::GetChannelAuthenticationCapabilities(err) => {
                write!(f, "Get Channel Authentication Capabilities failed: {err:?}")
            }
            Self::GetChannelCipherSuites(err) => {
                write!(f, "Get Channel Cipher Suites failed: {err:?}")
            }
            Self::InvalidCipherSuiteRecords(err) => {
                write!(f, "invalid channel cipher-suite records: {err}")
            }
            Self::IncompleteCipherSuiteList => f.write_str(
                "Get Channel Cipher Suites reached 64 full pages without a terminating short page",
            ),
        }
    }
}

impl std::error::Error for PreSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::BindSocket(err) => Some(err),
            Self::InvalidCipherSuiteRecords(err) => Some(err),
            Self::GetChannelAuthenticationCapabilities(_)
            | Self::GetChannelCipherSuites(_)
            | Self::IncompleteCipherSuiteList => None,
        }
    }
}

impl Rmcp {
    fn bind_presession_ipmi(&self) -> Result<Ipmi<v1_5::State>, PreSessionError> {
        let inactive = self
            .unbound_state
            .bind()
            .map_err(PreSessionError::BindSocket)?;
        let (socket, policy) = inactive.into_parts();
        let deadline = policy.deadline();
        Ok(Ipmi::new(v1_5::State::new(socket, policy, Some(deadline))))
    }

    /// Query channel authentication capabilities over unauthenticated session-less RMCP
    /// (IPMI v2.0 Revision 1.1, §22.13).
    ///
    /// Binds a fresh ephemeral UDP socket and sends `Get Channel Authentication Capabilities`
    /// (`NetFn::App`, command `0x38`) using `AuthType::None` and session ID `0`, without sending
    /// an ASF Presence Ping and without opening or mutating any active session on `self`.
    pub fn channel_authentication_capabilities(
        &self,
        channel: Channel,
        privilege: PrivilegeLevel,
    ) -> Result<ChannelAuthenticationCapabilities, PreSessionError> {
        let mut ipmi = self.bind_presession_ipmi()?;
        ipmi.send_recv(GetChannelAuthenticationCapabilities::new(
            channel, privilege,
        ))
        .map_err(PreSessionError::GetChannelAuthenticationCapabilities)
    }

    /// Discover all advertised RMCP+ cipher-suite records for `channel` and `payload` over
    /// unauthenticated session-less RMCP (IPMI v2.0 Revision 1.1, §22.15, Tables 22-17 and 22-18).
    ///
    /// Binds a fresh ephemeral UDP socket and queries consecutive `16`-byte pages (`0x00..=0x3F`,
    /// up to `64` pages / `1024` bytes) via `Get Channel Cipher Suites` (`NetFn::App`, command
    /// `0x54`) until either a terminating short page (`< 16` record bytes) or list index `0x3F`
    /// is received, without sending an ASF Presence Ping and without opening or mutating any
    /// active session on `self`. If byte `1024` cuts off mid-record, parsing fails closed with
    /// [`PreSessionError::InvalidCipherSuiteRecords`] (`CipherSuiteRecordError::IncompleteRecord`).
    pub fn channel_cipher_suites(
        &self,
        channel: Channel,
        payload: CipherSuitePayload,
    ) -> Result<Vec<CipherSuiteRecord>, PreSessionError> {
        let mut ipmi = self.bind_presession_ipmi()?;
        let mut raw_records = Vec::new();

        for index in 0..64u8 {
            let request = GetChannelCipherSuites::new_for_payload(channel, payload, index)
                .expect("index < 64");
            let page = ipmi
                .send_recv(request)
                .map_err(PreSessionError::GetChannelCipherSuites)?;
            raw_records.extend_from_slice(&page);
            if page.len() < 16 {
                break;
            }
        }

        ChannelCipherSuites::parse_records(&raw_records)
            .map_err(PreSessionError::InvalidCipherSuiteRecords)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{SocketAddr, UdpSocket},
        num::NonZeroU8,
        thread,
        time::{Duration, Instant},
    };

    use crate::{
        app::auth::{
            AuthType, CipherSuite, CipherSuitePayload, CipherSuiteRecord, CipherSuiteRecordError,
            PrivilegeLevel,
        },
        connection::{Channel, ChannelNumber, CompletionErrorCode, NetFn},
        IpmiError,
    };

    use super::{
        super::{
            asf::{ASFMessage, ASFMessageType},
            checksum::Checksum,
            header::RmcpHeader,
            socket::MAX_UNRELATED,
            v1_5, Rmcp, RmcpIpmiError, RmcpIpmiReceiveError, RmcpIpmiSendError,
        },
        PreSessionError,
    };

    fn bind_mock_bmc() -> UdpSocket {
        let socket = UdpSocket::bind("[::1]:0")
            .or_else(|_| UdpSocket::bind("127.0.0.1:0"))
            .unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
    }

    fn recv_ipmi_request(socket: &UdpSocket) -> (v1_5::Message, SocketAddr) {
        let mut buf = [0u8; 1024];
        let (len, peer) = socket.recv_from(&mut buf).unwrap();
        assert!(len > 4, "RMCP datagram too short");
        assert_ne!(
            buf[3] & 0x7F,
            0x06,
            "unexpected ASF Presence Ping during pre-session discovery"
        );
        assert_eq!(&buf[..4], &[0x06, 0x00, 0xFF, 0x07]);
        let message = v1_5::Message::from_data(None, &buf[4..len]).unwrap();
        assert_eq!(message.auth_type, AuthType::None);
        assert_eq!(message.session_id, 0);
        assert_eq!(message.session_sequence_number, 0);
        (message, peer)
    }

    fn build_ipmi_reply(
        request_ipmb: &[u8],
        sequence_override: Option<u8>,
        cc: u8,
        body: &[u8],
    ) -> Vec<u8> {
        let seq_byte = match sequence_override {
            Some(seq) => (seq << 2) | (request_ipmb[1] & 0x03),
            None => (request_ipmb[4] & 0xFC) | (request_ipmb[1] & 0x03),
        };
        let rs_netfn_lun = ((request_ipmb[1] & 0xFC) + 0x04) | (request_ipmb[4] & 0x03);
        let mut payload = vec![
            request_ipmb[3],
            rs_netfn_lun,
            0,
            request_ipmb[0],
            seq_byte,
            request_ipmb[5],
            cc,
        ];
        payload[2] = Checksum::from_iter(payload[..2].iter().copied());
        payload.extend_from_slice(body);
        payload.push(Checksum::from_iter(payload[3..].iter().copied()));
        let reply = v1_5::Message {
            auth_type: AuthType::None,
            session_sequence_number: 0,
            session_id: 0,
            payload,
        };
        RmcpHeader::new_ipmi()
            .write(|buffer| reply.write_data(None, buffer))
            .unwrap()
    }

    fn send_ipmi_reply(
        socket: &UdpSocket,
        peer: SocketAddr,
        request_ipmb: &[u8],
        cc: u8,
        body: &[u8],
    ) {
        let wire = build_ipmi_reply(request_ipmb, None, cc, body);
        socket.send_to(&wire, peer).unwrap();
    }

    fn assert_no_more_datagrams(socket: &UdpSocket) {
        socket
            .set_read_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        let mut buf = [0u8; 256];
        assert!(
            socket.recv_from(&mut buf).is_err(),
            "unexpected trailing UDP datagram from client"
        );
    }

    #[test]
    fn channel_authentication_capabilities_succeeds_without_asf_ping_and_stays_inactive() {
        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();

        let bmc = thread::spawn(move || {
            let (request, peer) = recv_ipmi_request(&socket);
            assert_eq!(request.payload[5], 0x38);
            assert_eq!(request.payload[4] >> 2, 0);
            assert_eq!(
                &request.payload[6..8],
                &[0x80 | 0x0E, u8::from(PrivilegeLevel::Administrator)]
            );
            send_ipmi_reply(
                &socket,
                peer,
                &request.payload,
                0x00,
                &[0x01, 0x84, 0x26, 0x03, 0x47, 0x1A, 0x00, 0x5A],
            );
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let caps = rmcp
            .channel_authentication_capabilities(Channel::Current, PrivilegeLevel::Administrator)
            .unwrap();
        bmc.join().unwrap();

        assert!(!rmcp.is_active());
        assert!(!rmcp.is_rmcp_plus());
        assert_eq!(caps.channel_number, 1);
        assert!(caps.md5);
        assert!(!caps.none);
        assert!(caps.kg_status);
        assert!(caps.non_null_usernames_enabled);
        assert!(caps.null_usernames_enabled);
        assert!(caps.ipmi2_connections_supported);
        assert!(caps.ipmi15_connections_supported);
        assert_eq!(caps.oem_id, [0x47, 0x1A, 0x00]);
        assert_eq!(caps.oem_auxiliary_data, 0x5A);
    }

    #[test]
    fn channel_cipher_suites_single_and_multi_page_with_ipmi_and_sol_payloads() {
        // 1. Single-page IPMI payload (< 16 bytes on page 0).
        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let single_bmc = thread::spawn(move || {
            let (request, peer) = recv_ipmi_request(&socket);
            assert_eq!(request.payload[5], 0x54);
            assert_eq!(request.payload[4] >> 2, 0);
            assert_eq!(&request.payload[6..9], &[0x0E, 0x00, 0x80]);
            send_ipmi_reply(
                &socket,
                peer,
                &request.payload,
                0x00,
                &[0x01, 0xC0, 3, 0x01, 0x41, 0x81, 0xC0, 17, 0x03, 0x44, 0x81],
            );
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let records = rmcp
            .channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi)
            .unwrap();
        single_bmc.join().unwrap();

        assert!(!rmcp.is_active());
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].standard_cipher_suite(), Some(CipherSuite::Id3));
        assert_eq!(records[1].standard_cipher_suite(), Some(CipherSuite::Id17));

        // 2. Multi-page SOL payload: exact 16-byte page 0 splitting a record + 2-byte page 1.
        let all_records = [
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0x03, 0x44, 0x81, // 8-byte OEM
            0xC0, 3, 0x01, 0x41, 0x81, // 5-byte Suite 3
            0xC0, 17, 0x03, 0x44, 0x81, // 5-byte Suite 17 (split 3 + 2 across pages)
        ];
        assert_eq!(all_records.len(), 18);

        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let ch1 = Channel::Numbered(ChannelNumber::new(NonZeroU8::new(1).unwrap()).unwrap());
        let multi_bmc = thread::spawn(move || {
            let mut expected_peer = None;
            for (index, chunk) in all_records.chunks(16).enumerate() {
                let (request, peer) = recv_ipmi_request(&socket);
                assert_eq!(*expected_peer.get_or_insert(peer), peer);
                assert_eq!(request.payload[5], 0x54);
                assert_eq!(request.payload[4] >> 2, index as u8);
                assert_eq!(&request.payload[6..9], &[0x01, 0x01, 0x80 | index as u8]);
                let mut body = vec![0x01];
                body.extend_from_slice(chunk);
                send_ipmi_reply(&socket, peer, &request.payload, 0x00, &body);
            }
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let records = rmcp
            .channel_cipher_suites(ch1, CipherSuitePayload::Sol)
            .unwrap();
        multi_bmc.join().unwrap();

        assert!(!rmcp.is_active());
        assert_eq!(
            records,
            vec![
                CipherSuiteRecord {
                    id: 0xAA,
                    oem_iana: Some(0x001A47),
                    authentication: 3,
                    integrity: vec![4],
                    confidentiality: vec![1],
                },
                CipherSuiteRecord {
                    id: 3,
                    oem_iana: None,
                    authentication: 1,
                    integrity: vec![1],
                    confidentiality: vec![1],
                },
                CipherSuiteRecord {
                    id: 17,
                    oem_iana: None,
                    authentication: 3,
                    integrity: vec![4],
                    confidentiality: vec![1],
                },
            ]
        );

        // 3. Exact 16-byte page 0 followed by an empty (0-byte) terminating page 1.
        let exact_16 = [
            0xC1, 0x10, 0x01, 0x02, 0x03, 0x01, 0x41, 0x81, // 8-byte OEM
            0xC1, 0x11, 0x04, 0x05, 0x06, 0x03, 0x44, 0x81, // 8-byte OEM
        ];
        assert_eq!(exact_16.len(), 16);

        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let exact_bmc = thread::spawn(move || {
            let (req0, peer0) = recv_ipmi_request(&socket);
            assert_eq!(&req0.payload[6..9], &[0x0E, 0x01, 0x80]);
            let mut body0 = vec![0x01];
            body0.extend_from_slice(&exact_16);
            send_ipmi_reply(&socket, peer0, &req0.payload, 0x00, &body0);

            let (req1, peer1) = recv_ipmi_request(&socket);
            assert_eq!(peer0, peer1);
            assert_eq!(req1.payload[4] >> 2, 1);
            assert_eq!(&req1.payload[6..9], &[0x0E, 0x01, 0x81]);
            send_ipmi_reply(&socket, peer1, &req1.payload, 0x00, &[0x01]);
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let records = rmcp
            .channel_cipher_suites(Channel::Current, CipherSuitePayload::Sol)
            .unwrap();
        exact_bmc.join().unwrap();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(CipherSuiteRecord::is_oem));
    }

    #[test]
    fn mixed_oem_and_standard_suite_17_records_are_returned_accurately() {
        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let bmc = thread::spawn(move || {
            let (request, peer) = recv_ipmi_request(&socket);
            assert_eq!(request.payload[5], 0x54);
            send_ipmi_reply(
                &socket,
                peer,
                &request.payload,
                0x00,
                &[
                    0x01, 0xC1, 0xAA, 0x47, 0x1A, 0x00, 0xFF, 0xC4, 0x41, 0xC0, 17, 0x03, 0x44,
                    0x81,
                ],
            );
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let records = rmcp
            .channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi)
            .unwrap();
        bmc.join().unwrap();

        assert_eq!(records.len(), 2);
        assert!(records[0].is_oem());
        assert_eq!(records[0].oem_iana, Some(0x001A47));
        assert_eq!(records[0].standard_cipher_suite(), None);
        assert_eq!(records[0].algorithms(), Some([0x3F, 4, 1]));

        assert!(!records[1].is_oem());
        assert_eq!(records[1].oem_iana, None);
        assert_eq!(records[1].standard_cipher_suite(), Some(CipherSuite::Id17));
        assert_eq!(records[1].algorithms(), Some([3, 4, 1]));
    }

    #[test]
    fn variable_length_multi_algorithm_records_are_returned_over_udp() {
        let all_records = [
            0xC0, 2, 0x01, 0x41, 0x44, 0x80, // 6-byte multi-integrity standard record
            0xC0, 12, 0x02, 0x43, 0x81, 0x82, // 6-byte multi-confidentiality standard record
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0x03, 0x41, 0x44, 0x80,
            0x81, // 10-byte multi-algorithm OEM record (split across pages)
            0xC0, 17, 0x03, 0x44, 0x81, // 5-byte Suite 17
        ];
        assert_eq!(all_records.len(), 27);

        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let bmc = thread::spawn(move || {
            for (index, chunk) in all_records.chunks(16).enumerate() {
                let (request, peer) = recv_ipmi_request(&socket);
                assert_eq!(request.payload[5], 0x54);
                assert_eq!(&request.payload[6..9], &[0x0E, 0x00, 0x80 | index as u8]);
                let mut body = vec![0x01];
                body.extend_from_slice(chunk);
                send_ipmi_reply(&socket, peer, &request.payload, 0x00, &body);
            }
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let records = rmcp
            .channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi)
            .unwrap();
        bmc.join().unwrap();

        assert_eq!(
            records,
            vec![
                CipherSuiteRecord {
                    id: 2,
                    oem_iana: None,
                    authentication: 1,
                    integrity: vec![1, 4],
                    confidentiality: vec![0],
                },
                CipherSuiteRecord {
                    id: 12,
                    oem_iana: None,
                    authentication: 2,
                    integrity: vec![3],
                    confidentiality: vec![1, 2],
                },
                CipherSuiteRecord {
                    id: 0xAA,
                    oem_iana: Some(0x001A47),
                    authentication: 3,
                    integrity: vec![1, 4],
                    confidentiality: vec![0, 1],
                },
                CipherSuiteRecord {
                    id: 17,
                    oem_iana: None,
                    authentication: 3,
                    integrity: vec![4],
                    confidentiality: vec![1],
                },
            ]
        );
        assert_eq!(records[0].algorithms(), None);
        assert_eq!(records[1].algorithms(), None);
        assert_eq!(records[2].algorithms(), None);
        assert_eq!(records[3].algorithms(), Some([3, 4, 1]));
    }

    #[test]
    fn sixty_four_page_lists_succeed_on_complete_boundary_and_fail_closed_if_truncated() {
        // 1. 1008-byte list (63 full 16-byte pages + empty terminating page 0x3F) succeeds.
        // 121 * 8 (OEM) + 7 * 5 (Suite 3) + 1 * 5 (Suite 17) = 968 + 35 + 5 = 1008 bytes.
        let mut records_1008 = Vec::with_capacity(1008);
        for id in 0..121u8 {
            records_1008.extend_from_slice(&[0xC1, id, 0x47, 0x1A, 0x00, 0x03, 0x44, 0x81]);
        }
        for _ in 0..7 {
            records_1008.extend_from_slice(&[0xC0, 3, 0x01, 0x41, 0x81]);
        }
        records_1008.extend_from_slice(&[0xC0, 17, 0x03, 0x44, 0x81]);
        assert_eq!(records_1008.len(), 1008);

        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let bmc = thread::spawn(move || {
            for (index, chunk) in records_1008.chunks(16).enumerate() {
                let (request, peer) = recv_ipmi_request(&socket);
                assert_eq!(request.payload[5], 0x54);
                assert_eq!(request.payload[4] >> 2, index as u8);
                assert_eq!(&request.payload[6..9], &[0x0E, 0x00, 0x80 | index as u8]);
                let mut body = vec![0x01];
                body.extend_from_slice(chunk);
                send_ipmi_reply(&socket, peer, &request.payload, 0x00, &body);
            }
            let (request, peer) = recv_ipmi_request(&socket);
            assert_eq!(request.payload[5], 0x54);
            assert_eq!(request.payload[4] >> 2, 63);
            assert_eq!(&request.payload[6..9], &[0x0E, 0x00, 0x80 | 63]);
            send_ipmi_reply(&socket, peer, &request.payload, 0x00, &[0x01]);
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(3)).unwrap();
        let parsed = rmcp
            .channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi)
            .unwrap();
        bmc.join().unwrap();

        assert_eq!(parsed.len(), 129);
        assert_eq!(
            parsed
                .last()
                .and_then(CipherSuiteRecord::standard_cipher_suite),
            Some(CipherSuite::Id17)
        );
        assert!(!rmcp.is_active());

        // 2. 1024-byte list (64 full 16-byte pages 0x00..=0x3F ending on a complete Suite 17
        // record at byte 1024) succeeds without requesting a 65th page.
        // 123 * 8 (OEM) + 7 * 5 (Suite 3) + 1 * 5 (Suite 17) = 984 + 35 + 5 = 1024 bytes.
        let mut records_1024 = Vec::with_capacity(1024);
        for id in 0..123u8 {
            records_1024.extend_from_slice(&[0xC1, id, 0x47, 0x1A, 0x00, 0x03, 0x44, 0x81]);
        }
        for _ in 0..7 {
            records_1024.extend_from_slice(&[0xC0, 3, 0x01, 0x41, 0x81]);
        }
        records_1024.extend_from_slice(&[0xC0, 17, 0x03, 0x44, 0x81]);
        assert_eq!(records_1024.len(), 1024);

        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let bmc = thread::spawn(move || {
            for (index, chunk) in records_1024.chunks(16).enumerate() {
                let (request, peer) = recv_ipmi_request(&socket);
                assert_eq!(request.payload[5], 0x54);
                assert_eq!(request.payload[4] >> 2, index as u8);
                assert_eq!(&request.payload[6..9], &[0x0E, 0x00, 0x80 | index as u8]);
                let mut body = vec![0x01];
                body.extend_from_slice(chunk);
                send_ipmi_reply(&socket, peer, &request.payload, 0x00, &body);
            }
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(3)).unwrap();
        let parsed = rmcp
            .channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi)
            .unwrap();
        bmc.join().unwrap();

        assert_eq!(parsed.len(), 131);
        assert_eq!(
            parsed
                .last()
                .and_then(CipherSuiteRecord::standard_cipher_suite),
            Some(CipherSuite::Id17)
        );
        assert!(!rmcp.is_active());

        // 3. 1024-byte list ending mid-record at byte 1024 fails closed with IncompleteRecord.
        // 204 * 5 (Suite 3) + 4 truncated bytes of Suite 17 = 1024 bytes.
        let mut truncated_1024 = Vec::with_capacity(1024);
        for _ in 0..204 {
            truncated_1024.extend_from_slice(&[0xC0, 3, 0x01, 0x41, 0x81]);
        }
        truncated_1024.extend_from_slice(&[0xC0, 17, 0x03, 0x44]);
        assert_eq!(truncated_1024.len(), 1024);

        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let bmc = thread::spawn(move || {
            for (index, chunk) in truncated_1024.chunks(16).enumerate() {
                let (request, peer) = recv_ipmi_request(&socket);
                assert_eq!(request.payload[5], 0x54);
                assert_eq!(request.payload[4] >> 2, index as u8);
                assert_eq!(&request.payload[6..9], &[0x0E, 0x00, 0x80 | index as u8]);
                let mut body = vec![0x01];
                body.extend_from_slice(chunk);
                send_ipmi_reply(&socket, peer, &request.payload, 0x00, &body);
            }
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(3)).unwrap();
        let result = rmcp.channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi);
        bmc.join().unwrap();

        assert!(matches!(
            result,
            Err(PreSessionError::InvalidCipherSuiteRecords(
                CipherSuiteRecordError::IncompleteRecord
            ))
        ));
        assert!(!rmcp.is_active());
    }

    #[test]
    fn malformed_cipher_suite_records_fail_closed() {
        let cases: &[(&[u8], CipherSuiteRecordError)] = &[
            (
                &[0x01, 0xC0, 17, 0x03],
                CipherSuiteRecordError::IncompleteRecord,
            ),
            (
                &[0x01, 0xC0, 2, 0x01, 0x41, 0x44, 0xC0, 17, 0x03, 0x44, 0x81],
                CipherSuiteRecordError::IncompleteRecord,
            ),
            (
                &[0x01, 0xC2, 0x00, 0x00, 0x00, 0x00],
                CipherSuiteRecordError::UnknownRecordMarker(0xC2),
            ),
            (
                &[0x01, 0xC0, 17, 0x03, 0x84, 0x81],
                CipherSuiteRecordError::InvalidAlgorithmTag {
                    offset: 3,
                    expected_tag: 0b01,
                    actual_byte: 0x84,
                },
            ),
            (
                &[0x01, 0xC0, 17, 0x03, 0x44, 0x81, 0x41],
                CipherSuiteRecordError::InvalidAlgorithmTag {
                    offset: 5,
                    expected_tag: 0b10,
                    actual_byte: 0x41,
                },
            ),
        ];

        for &(wire_body, expected_error) in cases {
            let socket = bind_mock_bmc();
            let address = socket.local_addr().unwrap();
            let body = wire_body.to_vec();
            let bmc = thread::spawn(move || {
                let (request, peer) = recv_ipmi_request(&socket);
                send_ipmi_reply(&socket, peer, &request.payload, 0x00, &body);
            });

            let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
            let result = rmcp.channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi);
            bmc.join().unwrap();

            match result {
                Err(PreSessionError::InvalidCipherSuiteRecords(actual)) => {
                    assert_eq!(actual, expected_error);
                }
                other => panic!("expected InvalidCipherSuiteRecords, got {other:?}"),
            }
        }
    }

    #[test]
    fn nonzero_completion_code_surfaces_as_ipmi_failed() {
        // 1. GetChannelAuthenticationCapabilities (0x38) -> 0xC1 InvalidCommand.
        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let bmc = thread::spawn(move || {
            let (request, peer) = recv_ipmi_request(&socket);
            send_ipmi_reply(&socket, peer, &request.payload, 0xC1, &[]);
        });
        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let auth_res =
            rmcp.channel_authentication_capabilities(Channel::Current, PrivilegeLevel::User);
        bmc.join().unwrap();
        assert!(matches!(
            auth_res,
            Err(PreSessionError::GetChannelAuthenticationCapabilities(
                IpmiError::Failed {
                    netfn: NetFn::App,
                    cmd: 0x38,
                    completion_code: CompletionErrorCode::InvalidCommand,
                    ..
                }
            ))
        ));

        // 2. GetChannelCipherSuites (0x54) -> 0xC1 InvalidCommand.
        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let bmc = thread::spawn(move || {
            let (request, peer) = recv_ipmi_request(&socket);
            send_ipmi_reply(&socket, peer, &request.payload, 0xC1, &[]);
        });
        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let suites_res = rmcp.channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi);
        bmc.join().unwrap();
        assert!(matches!(
            suites_res,
            Err(PreSessionError::GetChannelCipherSuites(IpmiError::Failed {
                netfn: NetFn::App,
                cmd: 0x54,
                completion_code: CompletionErrorCode::InvalidCommand,
                ..
            }))
        ));
    }

    #[test]
    fn timeout_sticky_cancellation_and_unrelated_datagram_budget() {
        // 1. Timeout against a silent peer.
        let silent_peer = bind_mock_bmc();
        let rmcp = Rmcp::new(silent_peer.local_addr().unwrap(), Duration::from_millis(80)).unwrap();
        let start = Instant::now();
        let timeout_res =
            rmcp.channel_authentication_capabilities(Channel::Current, PrivilegeLevel::User);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(matches!(
            timeout_res,
            Err(PreSessionError::GetChannelAuthenticationCapabilities(
                IpmiError::Connection(RmcpIpmiError::OutcomeUnknown(RmcpIpmiReceiveError::Timeout))
            ))
        ));

        // 2. Active cancellation + sticky CancellationToken across subsequent calls until reset.
        let rmcp = Rmcp::new(silent_peer.local_addr().unwrap(), Duration::from_secs(2)).unwrap();
        let token = rmcp.cancellation_token();
        let cancel_token = token.clone();
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            cancel_token.cancel();
        });
        let start = Instant::now();
        let cancelled_recv =
            rmcp.channel_authentication_capabilities(Channel::Current, PrivilegeLevel::User);
        canceller.join().unwrap();
        assert!(start.elapsed() < Duration::from_millis(500));
        assert!(matches!(
            cancelled_recv,
            Err(PreSessionError::GetChannelAuthenticationCapabilities(
                IpmiError::Connection(RmcpIpmiError::OutcomeUnknown(
                    RmcpIpmiReceiveError::Cancelled
                ))
            ))
        ));

        // Sticky token rejects the next call before sending any packet.
        let sticky_res = rmcp.channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi);
        assert!(matches!(
            sticky_res,
            Err(PreSessionError::GetChannelCipherSuites(
                IpmiError::Connection(RmcpIpmiError::Send(RmcpIpmiSendError::Cancelled))
            ))
        ));
        token.reset();
        drop(silent_peer);

        // 3. Skipping unrelated ASF frames and wrong-IPMB-sequence frames (< MAX_UNRELATED).
        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let noisy_bmc = thread::spawn(move || {
            let (request, peer) = recv_ipmi_request(&socket);
            let asf_ping = RmcpHeader::new_asf(0xFF).write_infallible(|buf| {
                ASFMessage {
                    message_tag: 0x11,
                    message_type: ASFMessageType::Ping,
                }
                .write_data(buf);
            });
            let wrong_seq_ipmi = build_ipmi_reply(
                &request.payload,
                Some(((request.payload[4] >> 2) + 1) & 0x3F),
                0x00,
                &[0x01, 0x80, 0x00, 0x02, 0, 0, 0, 0],
            );

            for i in 0..(MAX_UNRELATED - 1) {
                let frame = if i % 2 == 0 {
                    &asf_ping
                } else {
                    &wrong_seq_ipmi
                };
                socket.send_to(frame, peer).unwrap();
            }

            send_ipmi_reply(
                &socket,
                peer,
                &request.payload,
                0x00,
                &[0x01, 0x81, 0x00, 0x03, 0, 0, 0, 0],
            );
            assert_no_more_datagrams(&socket);
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let caps = rmcp
            .channel_authentication_capabilities(Channel::Current, PrivilegeLevel::User)
            .unwrap();
        noisy_bmc.join().unwrap();
        assert_eq!(caps.channel_number, 1);
        assert!(caps.none);
        assert!(caps.ipmi2_connections_supported);

        // 4. Flood of MAX_UNRELATED unrelated datagrams fails closed with TooManyUnrelatedPackets.
        let socket = bind_mock_bmc();
        let address = socket.local_addr().unwrap();
        let flood_bmc = thread::spawn(move || {
            let (request, peer) = recv_ipmi_request(&socket);
            let asf_ping = RmcpHeader::new_asf(0xFF).write_infallible(|buf| {
                ASFMessage {
                    message_tag: 0x22,
                    message_type: ASFMessageType::Ping,
                }
                .write_data(buf);
            });
            let wrong_seq_ipmi = build_ipmi_reply(
                &request.payload,
                Some(((request.payload[4] >> 2) + 7) & 0x3F),
                0x00,
                &[0x01],
            );

            for i in 0..MAX_UNRELATED {
                let frame = if i % 2 == 0 {
                    &asf_ping
                } else {
                    &wrong_seq_ipmi
                };
                socket.send_to(frame, peer).unwrap();
            }
            thread::sleep(Duration::from_millis(50));
        });

        let rmcp = Rmcp::new(address, Duration::from_secs(2)).unwrap();
        let flood_res = rmcp.channel_cipher_suites(Channel::Current, CipherSuitePayload::Ipmi);
        flood_bmc.join().unwrap();
        assert!(matches!(
            flood_res,
            Err(PreSessionError::GetChannelCipherSuites(
                IpmiError::Connection(RmcpIpmiError::OutcomeUnknown(
                    RmcpIpmiReceiveError::TooManyUnrelatedPackets
                ))
            ))
        ));
    }
}
