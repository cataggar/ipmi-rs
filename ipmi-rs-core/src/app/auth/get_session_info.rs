#![deny(missing_docs)]
//! IPMI Get Session Info command (IPMI v2.0 Revision 1.1, Section 22.20, Table 22-25).

use std::net::Ipv4Addr;
use std::num::NonZeroU8;

use crate::app::ChannelMediumType;
use crate::connection::{Channel, CompletionErrorCode, IpmiCommand, Message, NetFn};

use super::PrivilegeLevel;

/// Selector for which session to query with [`GetSessionInfo`].
///
/// Reference: IPMI v2.0 Revision 1.1, Section 22.20, Table 22-25.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionLookup {
    /// `0x00`: Return information for the active session on which this command was received.
    Current,
    /// `1..=0xFD`: Look up session slot `N`.
    SlotIndex(NonZeroU8),
    /// `0xFE` followed by 1-byte session handle.
    Handle(u8),
    /// `0xFF` followed by 4-byte little-endian session ID.
    Id(u32),
}

/// Get Session Info command (IPMI v2.0 Revision 1.1, Section 22.20, App `0x3D`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetSessionInfo {
    lookup: SessionLookup,
}

impl GetSessionInfo {
    /// Construct a `GetSessionInfo` command from `lookup`.
    ///
    /// Returns `None` if `lookup` is [`SessionLookup::SlotIndex`] with index `0xFE` or `0xFF`,
    /// which are reserved on-wire selector values for session handle and session ID queries.
    pub const fn new(lookup: SessionLookup) -> Option<Self> {
        match lookup {
            SessionLookup::SlotIndex(idx) if idx.get() >= 0xfe => None,
            _ => Some(Self { lookup }),
        }
    }

    /// Query information for the active session on which this command is received (`0x00`).
    pub const fn current() -> Self {
        Self {
            lookup: SessionLookup::Current,
        }
    }

    /// Query session slot `index` (`1..=0xFD`).
    ///
    /// Returns `None` for `0`, `0xFE`, or `0xFF`.
    pub const fn by_slot_index(index: u8) -> Option<Self> {
        match NonZeroU8::new(index) {
            Some(idx) if idx.get() <= 0xfd => Some(Self {
                lookup: SessionLookup::SlotIndex(idx),
            }),
            _ => None,
        }
    }

    /// Query session information by 1-byte session handle (`0xFE` selector).
    pub const fn by_handle(handle: u8) -> Self {
        Self {
            lookup: SessionLookup::Handle(handle),
        }
    }

    /// Query session information by 4-byte session ID (`0xFF` selector).
    pub const fn by_id(session_id: u32) -> Self {
        Self {
            lookup: SessionLookup::Id(session_id),
        }
    }

    /// Return the session lookup selector for this command.
    pub const fn lookup(self) -> SessionLookup {
        self.lookup
    }
}

impl From<GetSessionInfo> for Message {
    fn from(command: GetSessionInfo) -> Self {
        let data = match command.lookup {
            SessionLookup::Current => vec![0x00],
            SessionLookup::SlotIndex(idx) => vec![idx.get()],
            SessionLookup::Handle(handle) => vec![0xfe, handle],
            SessionLookup::Id(id) => {
                let [b0, b1, b2, b3] = id.to_le_bytes();
                vec![0xff, b0, b1, b2, b3]
            }
        };
        Message::new_request(NetFn::App, 0x3d, data)
    }
}

/// Session protocol reported in bits `[7:4]` of response byte 7 (`data[5]`).
///
/// Reference: IPMI v2.0 Revision 1.1, Section 22.20, Table 22-25.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionProtocol {
    /// `0x0`: IPMI v1.5 session messaging.
    Ipmi1_5,
    /// `0x1`: IPMI v2.0 / RMCP+ session messaging.
    Ipmi2_0RmcpPlus,
    /// Reserved or unspecified 4-bit protocol value (`0x2..=0xF`).
    Other(u8),
}

impl SessionProtocol {
    fn from_nibble(value: u8) -> Self {
        match value & 0x0f {
            0x00 => Self::Ipmi1_5,
            0x01 => Self::Ipmi2_0RmcpPlus,
            other => Self::Other(other),
        }
    }
}

/// Channel-specific remote console transport details from Get Session Info (`data[6..]`).
///
/// Reference: IPMI v2.0 Revision 1.1, Section 22.20, Table 22-25.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionTransportInfo {
    /// No channel-specific transport bytes were returned.
    None,
    /// 802.3 LAN or other LAN console endpoint (12 bytes).
    Lan {
        /// IPv4 address of the remote console.
        console_ip: Ipv4Addr,
        /// MAC address of the remote console.
        console_mac: [u8; 6],
        /// UDP port number of the remote console.
        ///
        /// Response bytes `18:19` are decoded as little-endian (`LSByte first`) per IPMI v2.0
        /// Table 22-25; [`ActiveSessionInfo::raw_transport`] preserves the raw bytes if a caller
        /// needs to inspect non-standard BMC encodings.
        console_port: u16,
    },
    /// Asynchronous serial/modem session parameters (6 bytes, or 8 bytes for PPP).
    SerialModem {
        /// Session activity type (`0` = IPMI messaging, `1` = callback, `2` = dial-out, `3` = TAP).
        session_activity_type: u8,
        /// Low 4-bit destination selector (`0` if not a callback or alert).
        destination_selector: u8,
        /// Remote console IPv4 address (`0.0.0.0` if non-PPP).
        console_ip: Ipv4Addr,
        /// Optional remote console UDP port (present for 8-byte PPP responses).
        console_port: Option<u16>,
    },
    /// Unrecognized or medium-specific non-empty transport payload.
    Other(Vec<u8>),
}

/// Details present when a queried session slot is active.
#[derive(Clone, Debug, PartialEq)]
pub struct ActiveSessionInfo {
    /// User ID (`1..=63`, or `0` for null user) associated with the session.
    pub user_id: u8,
    /// Current operating privilege level of the session.
    pub operating_privilege: PrivilegeLevel,
    /// Session messaging protocol version.
    pub protocol: SessionProtocol,
    /// Channel over which the session was activated.
    pub channel: Channel,
    /// Channel-specific transport metadata inferred from response length.
    pub transport: SessionTransportInfo,
    /// Raw channel-specific transport bytes (`data[6..]`).
    pub raw_transport: Vec<u8>,
}

impl Eq for ActiveSessionInfo {}

impl ActiveSessionInfo {
    /// Strictly decode [`Self::raw_transport`] according to a known [`ChannelMediumType`].
    ///
    /// Returns [`GetSessionInfoError::InvalidTransportLength`] when `medium` is an 802.3/other LAN
    /// medium without 12 transport bytes, or an asynchronous serial/modem medium without 6 or 8
    /// transport bytes.
    pub fn decode_transport_for_medium(
        &self,
        medium: ChannelMediumType,
    ) -> Result<SessionTransportInfo, GetSessionInfoError> {
        match medium {
            ChannelMediumType::Lan802_3 | ChannelMediumType::OtherLan => {
                let bytes: &[u8; 12] = self.raw_transport.as_slice().try_into().map_err(|_| {
                    GetSessionInfoError::InvalidTransportLength {
                        medium,
                        actual: self.raw_transport.len(),
                    }
                })?;
                Ok(decode_lan_transport(bytes))
            }
            ChannelMediumType::AsynchSerialModem => decode_serial_modem_transport(
                &self.raw_transport,
            )
            .ok_or(GetSessionInfoError::InvalidTransportLength {
                medium,
                actual: self.raw_transport.len(),
            }),
            _ => {
                if self.raw_transport.is_empty() {
                    Ok(SessionTransportInfo::None)
                } else {
                    Ok(SessionTransportInfo::Other(self.raw_transport.clone()))
                }
            }
        }
    }
}

/// Parsed response for [`GetSessionInfo`] (`App 0x3D`).
///
/// Reference: IPMI v2.0 Revision 1.1, Section 22.20, Table 22-25.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    /// BMC-assigned session handle (`0` when an inactive slot was queried by index).
    pub session_handle: u8,
    /// Total number of possible active sessions supported by the BMC (6-bit count).
    pub slot_count: u8,
    /// Number of currently active sessions on the BMC (6-bit count).
    pub active_sessions: u8,
    /// Active session details, or `None` when an inactive session slot was queried by index.
    pub active: Option<ActiveSessionInfo>,
}

/// Errors returned when executing or parsing [`GetSessionInfo`] (`App 0x3D`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GetSessionInfoError {
    /// Response had fewer bytes than required.
    NotEnoughData,
    /// Completion code `0x87`: invalid session ID in request.
    InvalidSessionId,
    /// Completion code `0x88`: invalid session handle in request.
    InvalidSessionHandle,
    /// Operating privilege byte was invalid or had nonzero reserved bits.
    InvalidPrivilege(u8),
    /// Channel nibble was reserved (`0x0C` or `0x0D`).
    InvalidChannel(u8),
    /// Transport data length did not match the expected channel medium format.
    InvalidTransportLength {
        /// Channel medium type used to interpret the transport tail.
        medium: ChannelMediumType,
        /// Actual number of transport bytes present.
        actual: usize,
    },
}

fn decode_lan_transport(bytes: &[u8; 12]) -> SessionTransportInfo {
    SessionTransportInfo::Lan {
        console_ip: Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]),
        console_mac: [bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9]],
        console_port: u16::from_le_bytes([bytes[10], bytes[11]]),
    }
}

fn decode_serial_modem_transport(bytes: &[u8]) -> Option<SessionTransportInfo> {
    match bytes.len() {
        6 => Some(SessionTransportInfo::SerialModem {
            session_activity_type: bytes[0],
            destination_selector: bytes[1] & 0x0f,
            console_ip: Ipv4Addr::new(bytes[2], bytes[3], bytes[4], bytes[5]),
            console_port: None,
        }),
        8 => Some(SessionTransportInfo::SerialModem {
            session_activity_type: bytes[0],
            destination_selector: bytes[1] & 0x0f,
            console_ip: Ipv4Addr::new(bytes[2], bytes[3], bytes[4], bytes[5]),
            console_port: Some(u16::from_le_bytes([bytes[6], bytes[7]])),
        }),
        _ => None,
    }
}

fn infer_transport(raw_transport: &[u8]) -> SessionTransportInfo {
    if raw_transport.is_empty() {
        SessionTransportInfo::None
    } else if let Ok(bytes) = <&[u8; 12]>::try_from(raw_transport) {
        decode_lan_transport(bytes)
    } else if let Some(serial) = decode_serial_modem_transport(raw_transport) {
        serial
    } else {
        SessionTransportInfo::Other(raw_transport.to_vec())
    }
}

impl IpmiCommand for GetSessionInfo {
    type Output = SessionInfo;
    type Error = GetSessionInfoError;

    fn handle_completion_code(code: CompletionErrorCode, _data: &[u8]) -> Option<Self::Error> {
        match code {
            CompletionErrorCode::CommandSpecific(0x87) => {
                Some(GetSessionInfoError::InvalidSessionId)
            }
            CompletionErrorCode::CommandSpecific(0x88) => {
                Some(GetSessionInfoError::InvalidSessionHandle)
            }
            _ => None,
        }
    }

    fn parse_success_response(data: &[u8]) -> Result<Self::Output, Self::Error> {
        if data.len() < 3 {
            return Err(GetSessionInfoError::NotEnoughData);
        }

        let session_handle = data[0];
        let slot_count = data[1] & 0x3f;
        let active_sessions = data[2] & 0x3f;

        if data.len() == 3 {
            if session_handle == 0 {
                return Ok(SessionInfo {
                    session_handle: 0,
                    slot_count,
                    active_sessions,
                    active: None,
                });
            }
            return Err(GetSessionInfoError::NotEnoughData);
        }

        if data.len() < 6 {
            return Err(GetSessionInfoError::NotEnoughData);
        }

        let user_id = data[3] & 0x3f;

        let raw_priv = data[4];
        if raw_priv & 0xf0 != 0 {
            return Err(GetSessionInfoError::InvalidPrivilege(raw_priv));
        }
        let operating_privilege = PrivilegeLevel::try_from(raw_priv)
            .map_err(|_| GetSessionInfoError::InvalidPrivilege(raw_priv))?;

        let protocol = SessionProtocol::from_nibble((data[5] >> 4) & 0x0f);
        let raw_ch = data[5] & 0x0f;
        let channel = Channel::new(raw_ch).ok_or(GetSessionInfoError::InvalidChannel(raw_ch))?;

        let raw_transport = data[6..].to_vec();
        let transport = infer_transport(&raw_transport);

        Ok(SessionInfo {
            session_handle,
            slot_count,
            active_sessions,
            active: Some(ActiveSessionInfo {
                user_id,
                operating_privilege,
                protocol,
                channel,
                transport,
                raw_transport,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_all_session_lookup_variants() {
        let current = GetSessionInfo::current();
        assert_eq!(current.lookup(), SessionLookup::Current);
        let msg: Message = current.into();
        assert_eq!(msg.netfn_raw(), 0x06);
        assert_eq!(msg.cmd(), 0x3d);
        assert_eq!(msg.data(), [0x00]);

        let slot = GetSessionInfo::by_slot_index(1).unwrap();
        assert_eq!(
            slot.lookup(),
            SessionLookup::SlotIndex(NonZeroU8::new(1).unwrap())
        );
        let msg: Message = slot.into();
        assert_eq!(msg.netfn_raw(), 0x06);
        assert_eq!(msg.cmd(), 0x3d);
        assert_eq!(msg.data(), [0x01]);

        let max_slot = GetSessionInfo::by_slot_index(0xfd).unwrap();
        let msg: Message = max_slot.into();
        assert_eq!(msg.data(), [0xfd]);

        let handle = GetSessionInfo::by_handle(0x42);
        assert_eq!(handle.lookup(), SessionLookup::Handle(0x42));
        let msg: Message = handle.into();
        assert_eq!(msg.netfn_raw(), 0x06);
        assert_eq!(msg.cmd(), 0x3d);
        assert_eq!(msg.data(), [0xfe, 0x42]);

        let by_id = GetSessionInfo::by_id(0x89ab_cdef);
        assert_eq!(by_id.lookup(), SessionLookup::Id(0x89ab_cdef));
        let msg: Message = by_id.into();
        assert_eq!(msg.netfn_raw(), 0x06);
        assert_eq!(msg.cmd(), 0x3d);
        assert_eq!(msg.data(), [0xff, 0xef, 0xcd, 0xab, 0x89]);
    }

    #[test]
    fn rejects_invalid_slot_indices() {
        assert_eq!(GetSessionInfo::by_slot_index(0), None);
        assert_eq!(GetSessionInfo::by_slot_index(0xfe), None);
        assert_eq!(GetSessionInfo::by_slot_index(0xff), None);

        assert_eq!(
            GetSessionInfo::new(SessionLookup::SlotIndex(NonZeroU8::new(0xfe).unwrap())),
            None
        );
        assert_eq!(
            GetSessionInfo::new(SessionLookup::SlotIndex(NonZeroU8::new(0xff).unwrap())),
            None
        );
        assert_eq!(
            GetSessionInfo::new(SessionLookup::SlotIndex(NonZeroU8::new(0xfd).unwrap())),
            GetSessionInfo::by_slot_index(0xfd)
        );
    }

    #[test]
    fn parses_inactive_slot_and_rejects_short_or_nonzero_three_byte_response() {
        for short in [&[][..], &[0x00], &[0x00, 0x10]] {
            assert_eq!(
                GetSessionInfo::parse_success_response(short),
                Err(GetSessionInfoError::NotEnoughData)
            );
        }

        let inactive = GetSessionInfo::parse_success_response(&[0x00, 0xd0, 0xc3]).unwrap();
        assert_eq!(
            inactive,
            SessionInfo {
                session_handle: 0,
                slot_count: 16,
                active_sessions: 3,
                active: None,
            }
        );

        assert_eq!(
            GetSessionInfo::parse_success_response(&[0x01, 0x10, 0x03]),
            Err(GetSessionInfoError::NotEnoughData)
        );
        assert_eq!(
            GetSessionInfo::parse_success_response(&[0x01, 0x10, 0x03, 0x02, 0x04]),
            Err(GetSessionInfoError::NotEnoughData)
        );
    }

    #[test]
    fn parses_active_rmcp_plus_lan_session() {
        let data = [
            0x07, // session handle
            0x10, // 16 slots
            0x02, // 2 active sessions
            0xc3, // user_id = 3 (reserved upper bits masked)
            0x04, // Administrator
            0x11, // protocol = IPMI 2.0/RMCP+ (0x1), channel = 1
            192, 168, 10, 42, // console IP
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // console MAC
            0x39, 0x30, // console port 0x3039 = 12345 (LE)
        ];

        let info = GetSessionInfo::parse_success_response(&data).unwrap();
        assert_eq!(info.session_handle, 7);
        assert_eq!(info.slot_count, 16);
        assert_eq!(info.active_sessions, 2);

        let active = info.active.unwrap();
        assert_eq!(active.user_id, 3);
        assert_eq!(active.operating_privilege, PrivilegeLevel::Administrator);
        assert_eq!(active.protocol, SessionProtocol::Ipmi2_0RmcpPlus);
        assert_eq!(active.channel, Channel::new(1).unwrap());
        assert_eq!(
            active.transport,
            SessionTransportInfo::Lan {
                console_ip: Ipv4Addr::new(192, 168, 10, 42),
                console_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                console_port: 12345,
            }
        );
        assert_eq!(active.raw_transport, &data[6..]);
    }

    #[test]
    fn parses_active_serial_modem_and_minimal_sessions() {
        let serial_6 = [
            0x02, 0x08, 0x01, 0x01, 0x03, // Operator
            0x02, // IPMI 1.5, channel 2
            0x01, // callback messaging active
            0xf5, // destination selector = 5 (upper nibble masked)
            0, 0, 0, 0,
        ];
        let parsed_6 = GetSessionInfo::parse_success_response(&serial_6)
            .unwrap()
            .active
            .unwrap();
        assert_eq!(parsed_6.operating_privilege, PrivilegeLevel::Operator);
        assert_eq!(parsed_6.protocol, SessionProtocol::Ipmi1_5);
        assert_eq!(
            parsed_6.transport,
            SessionTransportInfo::SerialModem {
                session_activity_type: 1,
                destination_selector: 5,
                console_ip: Ipv4Addr::UNSPECIFIED,
                console_port: None,
            }
        );

        let serial_8 = [
            0x03, 0x08, 0x01, 0x02, 0x02, // User
            0x02, // IPMI 1.5, channel 2
            0x00, // IPMI messaging active
            0x00, 10, 0, 0, 2, 0xb8, 0x0b, // port 3000 (LE)
        ];
        let parsed_8 = GetSessionInfo::parse_success_response(&serial_8)
            .unwrap()
            .active
            .unwrap();
        assert_eq!(
            parsed_8.transport,
            SessionTransportInfo::SerialModem {
                session_activity_type: 0,
                destination_selector: 0,
                console_ip: Ipv4Addr::new(10, 0, 0, 2),
                console_port: Some(3000),
            }
        );

        let minimal_6 = [0x04, 0x04, 0x01, 0x01, 0x04, 0x2f];
        let parsed_min = GetSessionInfo::parse_success_response(&minimal_6)
            .unwrap()
            .active
            .unwrap();
        assert_eq!(parsed_min.protocol, SessionProtocol::Other(2));
        assert_eq!(parsed_min.channel, Channel::System);
        assert_eq!(parsed_min.transport, SessionTransportInfo::None);
        assert!(parsed_min.raw_transport.is_empty());
    }

    #[test]
    fn decode_transport_for_medium_validates_lengths() {
        let minimal = GetSessionInfo::parse_success_response(&[0x01, 0x04, 0x01, 0x01, 0x04, 0x11])
            .unwrap()
            .active
            .unwrap();

        assert_eq!(
            minimal.decode_transport_for_medium(ChannelMediumType::Lan802_3),
            Err(GetSessionInfoError::InvalidTransportLength {
                medium: ChannelMediumType::Lan802_3,
                actual: 0,
            })
        );
        assert_eq!(
            minimal.decode_transport_for_medium(ChannelMediumType::OtherLan),
            Err(GetSessionInfoError::InvalidTransportLength {
                medium: ChannelMediumType::OtherLan,
                actual: 0,
            })
        );
        assert_eq!(
            minimal.decode_transport_for_medium(ChannelMediumType::AsynchSerialModem),
            Err(GetSessionInfoError::InvalidTransportLength {
                medium: ChannelMediumType::AsynchSerialModem,
                actual: 0,
            })
        );
        assert_eq!(
            minimal.decode_transport_for_medium(ChannelMediumType::SystemInterface),
            Ok(SessionTransportInfo::None)
        );

        let custom_tail = GetSessionInfo::parse_success_response(&[
            0x01, 0x04, 0x01, 0x01, 0x04, 0x11, 0xaa, 0xbb, 0xcc,
        ])
        .unwrap()
        .active
        .unwrap();
        assert_eq!(
            custom_tail.transport,
            SessionTransportInfo::Other(vec![0xaa, 0xbb, 0xcc])
        );
        assert_eq!(
            custom_tail.decode_transport_for_medium(ChannelMediumType::Oem(0x60)),
            Ok(SessionTransportInfo::Other(vec![0xaa, 0xbb, 0xcc]))
        );
    }

    #[test]
    fn rejects_invalid_privilege_and_channel_and_maps_completion_codes() {
        for bad_priv in [0x00, 0x06, 0x14, 0x84] {
            assert_eq!(
                GetSessionInfo::parse_success_response(&[0x01, 0x04, 0x01, 0x01, bad_priv, 0x11]),
                Err(GetSessionInfoError::InvalidPrivilege(bad_priv))
            );
        }

        for bad_ch in [0x0c, 0x0d] {
            assert_eq!(
                GetSessionInfo::parse_success_response(&[
                    0x01,
                    0x04,
                    0x01,
                    0x01,
                    0x04,
                    0x10 | bad_ch
                ]),
                Err(GetSessionInfoError::InvalidChannel(bad_ch))
            );
        }

        assert_eq!(
            GetSessionInfo::handle_completion_code(CompletionErrorCode::CommandSpecific(0x87), &[]),
            Some(GetSessionInfoError::InvalidSessionId)
        );
        assert_eq!(
            GetSessionInfo::handle_completion_code(CompletionErrorCode::CommandSpecific(0x88), &[]),
            Some(GetSessionInfoError::InvalidSessionHandle)
        );
        assert_eq!(
            GetSessionInfo::handle_completion_code(
                CompletionErrorCode::try_from(0xd4).unwrap(),
                &[]
            ),
            None
        );
    }
}
