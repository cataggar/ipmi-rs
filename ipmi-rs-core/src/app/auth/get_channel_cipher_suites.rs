use crate::connection::{Channel, IpmiCommand, Message, NetFn};

use super::{AuthenticationAlgorithm, ConfidentialityAlgorithm, IntegrityAlgorithm};

/// Payload type queried by [`GetChannelCipherSuites`] (IPMI v2.0 §22.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuitePayload {
    /// Standard IPMI messaging payload (`0x00`).
    Ipmi,
    /// Serial-over-LAN payload (`0x01`).
    Sol,
}

impl From<CipherSuitePayload> for u8 {
    fn from(value: CipherSuitePayload) -> Self {
        match value {
            CipherSuitePayload::Ipmi => 0x00,
            CipherSuitePayload::Sol => 0x01,
        }
    }
}

/// The Get Channel Cipher Suites command (IPMI v2.0 §22.15).
#[derive(Debug, Clone)]
pub struct GetChannelCipherSuites {
    channel: Channel,
    payload: CipherSuitePayload,
    list_index: u8,
}

impl From<GetChannelCipherSuites> for Message {
    fn from(value: GetChannelCipherSuites) -> Self {
        Message::new_request(
            NetFn::App,
            0x54,
            vec![
                value.channel.value(),
                u8::from(value.payload),
                0x80 | value.list_index,
            ],
        )
    }
}

impl GetChannelCipherSuites {
    /// Create a new `GetChannelCipherSuites` for the standard IPMI payload (`0x00`).
    ///
    /// Returns `None` if `list_index > 0x3F`.
    pub fn new(channel: Channel, list_index: u8) -> Option<Self> {
        Self::new_for_payload(channel, CipherSuitePayload::Ipmi, list_index)
    }

    /// Create a new `GetChannelCipherSuites` for the specified [`CipherSuitePayload`].
    ///
    /// Returns `None` if `list_index > 0x3F`.
    pub fn new_for_payload(
        channel: Channel,
        payload: CipherSuitePayload,
        list_index: u8,
    ) -> Option<Self> {
        if list_index > 0x3F {
            None
        } else {
            Some(Self {
                channel,
                payload,
                list_index,
            })
        }
    }
}

/// A standard (`0xC0`) or OEM (`0xC1`) cipher-suite record advertised by a channel (IPMI v2.0 Table 22-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherSuiteRecord {
    /// Cipher suite ID (`byte 2` of the record).
    pub id: u8,
    /// 24-bit OEM IANA enterprise number for `0xC1` OEM records; `None` for `0xC0` standard records.
    pub oem_iana: Option<u32>,
    /// Six-bit authentication algorithm number.
    pub authentication: u8,
    /// Six-bit integrity algorithm number.
    pub integrity: u8,
    /// Six-bit confidentiality algorithm number.
    pub confidentiality: u8,
}

impl CipherSuiteRecord {
    /// Returns `true` if this is an OEM (`0xC1`) cipher-suite record.
    pub const fn is_oem(&self) -> bool {
        self.oem_iana.is_some()
    }

    /// Returns the known standard [`CipherSuite`] when this is a standard (`0xC0`) record
    /// with a recognized suite ID, or `None` for OEM (`0xC1`) and unknown standard records.
    pub fn standard_cipher_suite(&self) -> Option<CipherSuite> {
        if self.oem_iana.is_none() {
            CipherSuite::from_id(self.id)
        } else {
            None
        }
    }

    /// Returns the `[authentication, integrity, confidentiality]` six-bit algorithm numbers.
    pub const fn algorithms(&self) -> [u8; 3] {
        [self.authentication, self.integrity, self.confidentiality]
    }
}

/// Error decoding concatenated Get Channel Cipher Suites record bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuiteRecordError {
    /// A standard (`0xC0`, 5-byte) or OEM (`0xC1`, 8-byte) record was truncated.
    IncompleteRecord,
    /// Encountered an unrecognized start-of-record byte (neither `0xC0` nor `0xC1`).
    UnknownRecordMarker(u8),
    /// A standard (`0xC0`) algorithm byte carried a reserved or mismatched category tag in bits `[7:6]`.
    InvalidAlgorithmTag {
        /// Byte offset within the concatenated record slice.
        offset: usize,
        /// Expected two-bit category tag (`0b00` auth, `0b01` integrity, `0b10` confidentiality).
        expected_tag: u8,
        /// Actual wire byte encountered.
        actual_byte: u8,
    },
}

impl core::fmt::Display for CipherSuiteRecordError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IncompleteRecord => f.write_str("incomplete Get Channel Cipher Suites record"),
            Self::UnknownRecordMarker(marker) => {
                write!(
                    f,
                    "unknown Get Channel Cipher Suites record marker 0x{marker:02X}"
                )
            }
            Self::InvalidAlgorithmTag {
                offset,
                expected_tag,
                actual_byte,
            } => {
                write!(
                    f,
                    "invalid cipher-suite algorithm tag at byte offset {offset}: expected 0b{expected_tag:02b}, got 0x{actual_byte:02X}"
                )
            }
        }
    }
}

impl std::error::Error for CipherSuiteRecordError {}

fn parse_one_record(
    data: &[u8],
    offset: usize,
) -> Result<(CipherSuiteRecord, usize), CipherSuiteRecordError> {
    let Some(&marker) = data.get(offset) else {
        return Err(CipherSuiteRecordError::IncompleteRecord);
    };
    let remaining = data.len() - offset;
    match marker {
        0xC0 => {
            if remaining < 5 {
                return Err(CipherSuiteRecordError::IncompleteRecord);
            }
            let auth_offset = offset + 2;
            let auth_byte = data[auth_offset];
            if (auth_byte >> 6) != 0b00 {
                return Err(CipherSuiteRecordError::InvalidAlgorithmTag {
                    offset: auth_offset,
                    expected_tag: 0b00,
                    actual_byte: auth_byte,
                });
            }

            let integ_offset = offset + 3;
            let integ_byte = data[integ_offset];
            if !matches!(integ_byte >> 6, 0b00 | 0b01) {
                return Err(CipherSuiteRecordError::InvalidAlgorithmTag {
                    offset: integ_offset,
                    expected_tag: 0b01,
                    actual_byte: integ_byte,
                });
            }

            let conf_offset = offset + 4;
            let conf_byte = data[conf_offset];
            if !matches!(conf_byte >> 6, 0b00 | 0b10) {
                return Err(CipherSuiteRecordError::InvalidAlgorithmTag {
                    offset: conf_offset,
                    expected_tag: 0b10,
                    actual_byte: conf_byte,
                });
            }

            Ok((
                CipherSuiteRecord {
                    id: data[offset + 1],
                    oem_iana: None,
                    authentication: auth_byte & 0x3F,
                    integrity: integ_byte & 0x3F,
                    confidentiality: conf_byte & 0x3F,
                },
                offset + 5,
            ))
        }
        0xC1 => {
            if remaining < 8 {
                return Err(CipherSuiteRecordError::IncompleteRecord);
            }
            let iana =
                u32::from_le_bytes([data[offset + 2], data[offset + 3], data[offset + 4], 0]);
            Ok((
                CipherSuiteRecord {
                    id: data[offset + 1],
                    oem_iana: Some(iana),
                    authentication: data[offset + 5] & 0x3F,
                    integrity: data[offset + 6] & 0x3F,
                    confidentiality: data[offset + 7] & 0x3F,
                },
                offset + 8,
            ))
        }
        other => Err(CipherSuiteRecordError::UnknownRecordMarker(other)),
    }
}

/// Data describing the supported cipher suites for a channel.
#[derive(Debug, Clone)]
pub struct ChannelCipherSuites {
    data_length: usize,
    record_data: [u8; 16],
}

impl ChannelCipherSuites {
    /// Parse concatenated Get Channel Cipher Suites record bytes into standard (`0xC0`)
    /// and OEM (`0xC1`) [`CipherSuiteRecord`]s (IPMI v2.0 §22.15, Table 22-18).
    pub fn parse_records(data: &[u8]) -> Result<Vec<CipherSuiteRecord>, CipherSuiteRecordError> {
        let mut records = Vec::new();
        let mut offset = 0;

        while offset < data.len() {
            let (record, next_offset) = parse_one_record(data, offset)?;
            records.push(record);
            offset = next_offset;
        }

        Ok(records)
    }

    /// Parse the data returned from a Get Channel Cipher Suites command, yielding known
    /// standard [`CipherSuite`] entries and skipping valid OEM (`0xC1`) or unrecognized
    /// standard suite records.
    pub fn parse_full_data(data: &[u8]) -> impl Iterator<Item = CipherSuite> + '_ {
        struct Iter<'a> {
            data: &'a [u8],
            offset: usize,
            failed: bool,
        }

        impl Iterator for Iter<'_> {
            type Item = CipherSuite;

            fn next(&mut self) -> Option<Self::Item> {
                while !self.failed && self.offset < self.data.len() {
                    match parse_one_record(self.data, self.offset) {
                        Ok((record, next_offset)) => {
                            self.offset = next_offset;
                            if let Some(suite) = record.standard_cipher_suite() {
                                return Some(suite);
                            }
                            #[cfg(feature = "log")]
                            if record.is_oem() {
                                log::debug!(
                                    "Skipping OEM cipher suite record ID 0x{:02X}",
                                    record.id
                                );
                            } else {
                                log::warn!("Unknown cipher suite ID: 0x{:02X?}", record.id);
                            }
                        }
                        Err(err) => {
                            #[cfg(feature = "log")]
                            log::warn!(
                                "Stopping cipher suite iteration on malformed record: {err}"
                            );
                            #[cfg(not(feature = "log"))]
                            let _ = err;
                            self.failed = true;
                            return None;
                        }
                    }
                }

                None
            }
        }

        Iter {
            data,
            offset: 0,
            failed: false,
        }
    }
}

impl core::ops::Deref for ChannelCipherSuites {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.record_data[..self.data_length]
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TooMuchData;

impl IpmiCommand for GetChannelCipherSuites {
    type Output = ChannelCipherSuites;

    type Error = TooMuchData;

    fn parse_success_response(data: &[u8]) -> Result<Self::Output, Self::Error> {
        // The first byte identifies the channel; up to 16 record bytes follow.
        if data.is_empty() || data.len() > 17 {
            return Err(TooMuchData);
        }

        let mut record_data = [0u8; 16];
        record_data[..data.len() - 1].copy_from_slice(&data[1..]);

        Ok(ChannelCipherSuites {
            record_data,
            data_length: data.len() - 1,
        })
    }
}

macro_rules ! cipher_suite {
    ($([$id:ident, $id_value:literal, $auth:literal, $integrity:literal, $confidentiality:literal]),*) => {

        #[derive(Debug, Clone, Copy, PartialEq)]
        pub enum CipherSuite {
            $(
                $id,
            )*
        }

        impl CipherSuite {
            pub fn id(&self) -> u8 {
                match self {
                    $(
                        Self::$id => $id_value,
                    )*
                }
            }

            pub fn from_id(value: u8) -> Option<Self> {
                match value {
                    $(
                        $id_value => Some(Self::$id),
                    )*
                    _ => None,
                }
            }

            pub fn from_suite(suite: [u8; 3]) -> Option<Self> {
                match suite {
                    $(
                        [$auth, $integrity, $confidentiality] => return Some(Self::$id),
                    )*
                    _ => return None,
                }
            }

            pub fn into_suite(&self) -> [u8; 3] {
                match self {
                    $(
                        Self::$id => [$auth, $integrity, $confidentiality],
                    )*
                }
            }

            pub fn as_suite(&self) -> &'static [u8; 3] {
                match self {
                    $(
                        Self::$id => &[$auth, $integrity, $confidentiality],
                    )*
                }
            }

            pub fn authentication(&self) -> AuthenticationAlgorithm {
                let auth = self.as_suite()[0];
                TryFrom::try_from(auth).unwrap()
            }

            pub fn integrity(&self) -> IntegrityAlgorithm {
                let integ = self.as_suite()[1];
                TryFrom::try_from(integ).unwrap()
            }

            pub fn confidentiality(&self) -> ConfidentialityAlgorithm {
                let conf = self.as_suite()[2];
                TryFrom::try_from(conf).unwrap()
            }
        }
    }
}

cipher_suite! {
    [Id0, 0, 0x00, 0x00, 0x00],
    [Id1, 1, 0x01, 0x00, 0x00],
    [Id2, 2, 0x01, 0x01, 0x00],
    [Id3, 3, 0x01, 0x01, 0x01],
    [Id4, 4, 0x01, 0x01, 0x02],
    [Id5, 5, 0x01, 0x01, 0x03],
    [Id6, 6, 0x02, 0x00, 0x00],
    [Id7, 7, 0x02, 0x02, 0x00],
    [Id8, 8, 0x02, 0x02, 0x01],
    [Id9, 9, 0x02, 0x02, 0x02],
    [Id10, 10, 0x02, 0x02, 0x03],
    [Id11, 11, 0x02, 0x03, 0x00],
    [Id12, 12, 0x02, 0x03, 0x01],
    [Id13, 13, 0x02, 0x03, 0x02],
    [Id14, 14, 0x02, 0x03, 0x03],
    [Id15, 15, 0x03, 0x00, 0x00],
    [Id16, 16, 0x03, 0x04, 0x00],
    [Id17, 17, 0x03, 0x04, 0x01],
    [Id18, 18, 0x03, 0x04, 0x02],
    [Id19, 19, 0x03, 0x04, 0x03]
}

#[cfg(test)]
mod tests {
    use super::{
        ChannelCipherSuites, CipherSuite, CipherSuitePayload, CipherSuiteRecord,
        CipherSuiteRecordError, GetChannelCipherSuites,
    };
    use crate::connection::{Channel, IpmiCommand, Message};

    #[test]
    fn channel_cipher_suites_wire_pages_and_response_header() {
        let request: Message = GetChannelCipherSuites::new(Channel::Current, 2)
            .unwrap()
            .into();
        assert_eq!(request.data(), [0x0e, 0, 0x82]);

        let response = <GetChannelCipherSuites as IpmiCommand>::parse_success_response(&[
            0x01, 0xc0, 17, 3, 4, 1,
        ])
        .unwrap();
        assert_eq!(&*response, &[0xc0, 17, 3, 4, 1]);
        assert_eq!(
            ChannelCipherSuites::parse_full_data(&response).collect::<Vec<_>>(),
            vec![CipherSuite::Id17]
        );
        assert_eq!(
            <GetChannelCipherSuites as IpmiCommand>::parse_success_response(&[0; 17])
                .unwrap()
                .len(),
            16
        );
        assert!(GetChannelCipherSuites::new(Channel::Current, 64).is_none());
        assert!(<GetChannelCipherSuites as IpmiCommand>::parse_success_response(&[]).is_err());
        assert!(<GetChannelCipherSuites as IpmiCommand>::parse_success_response(&[0; 18]).is_err());
    }

    #[test]
    fn new_for_payload_encodes_payload_and_validates_list_index() {
        assert_eq!(u8::from(CipherSuitePayload::Ipmi), 0x00);
        assert_eq!(u8::from(CipherSuitePayload::Sol), 0x01);

        let ipmi_req: Message =
            GetChannelCipherSuites::new_for_payload(Channel::Current, CipherSuitePayload::Ipmi, 0)
                .unwrap()
                .into();
        assert_eq!(ipmi_req.data(), [0x0e, 0x00, 0x80]);

        let sol_req: Message = GetChannelCipherSuites::new_for_payload(
            Channel::Current,
            CipherSuitePayload::Sol,
            0x3F,
        )
        .unwrap()
        .into();
        assert_eq!(sol_req.data(), [0x0e, 0x01, 0xbf]);

        assert!(GetChannelCipherSuites::new_for_payload(
            Channel::Current,
            CipherSuitePayload::Ipmi,
            0x40,
        )
        .is_none());
        assert!(GetChannelCipherSuites::new_for_payload(
            Channel::Current,
            CipherSuitePayload::Sol,
            0x40,
        )
        .is_none());
    }

    #[test]
    fn parse_records_decodes_empty_standard_oem_and_mixed_lists() {
        assert_eq!(ChannelCipherSuites::parse_records(&[]), Ok(Vec::new()));

        let expected_std = CipherSuiteRecord {
            id: 17,
            oem_iana: None,
            authentication: 3,
            integrity: 4,
            confidentiality: 1,
        };
        assert!(!expected_std.is_oem());
        assert_eq!(
            expected_std.standard_cipher_suite(),
            Some(CipherSuite::Id17)
        );
        assert_eq!(expected_std.algorithms(), [3, 4, 1]);

        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0, 17, 0x03, 0x44, 0x81]),
            Ok(vec![expected_std])
        );
        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0, 17, 3, 4, 1]),
            Ok(vec![expected_std])
        );

        let oem_bytes = [0xC1, 0xAA, 0x47, 0x1A, 0x00, 0x03, 0x44, 0x81];
        let expected_oem = CipherSuiteRecord {
            id: 0xAA,
            oem_iana: Some(0x1A47),
            authentication: 3,
            integrity: 4,
            confidentiality: 1,
        };
        assert!(expected_oem.is_oem());
        assert_eq!(expected_oem.standard_cipher_suite(), None);
        assert_eq!(expected_oem.algorithms(), [3, 4, 1]);
        assert_eq!(
            ChannelCipherSuites::parse_records(&oem_bytes),
            Ok(vec![expected_oem])
        );

        let oem_with_std_id_bytes = [0xC1, 17, 0x47, 0x1A, 0x00, 0x03, 0x44, 0x81];
        let oem_with_std_id = ChannelCipherSuites::parse_records(&oem_with_std_id_bytes).unwrap();
        assert_eq!(oem_with_std_id.len(), 1);
        assert!(oem_with_std_id[0].is_oem());
        assert_eq!(oem_with_std_id[0].standard_cipher_suite(), None);

        let mut mixed = Vec::from(oem_bytes);
        mixed.extend_from_slice(&[0xC0, 17, 0x03, 0x44, 0x81]);
        assert_eq!(
            ChannelCipherSuites::parse_records(&mixed),
            Ok(vec![expected_oem, expected_std])
        );

        let vendor_oem_then_17 = [
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0xFF, 0xC4, 0x41, 0xC0, 17, 0x03, 0x44, 0x81,
        ];
        assert_eq!(
            ChannelCipherSuites::parse_records(&vendor_oem_then_17),
            Ok(vec![
                CipherSuiteRecord {
                    id: 0xAA,
                    oem_iana: Some(0x1A47),
                    authentication: 0x3F,
                    integrity: 4,
                    confidentiality: 1,
                },
                expected_std,
            ])
        );
    }

    #[test]
    fn parse_full_data_skips_oem_and_unknown_standard_records() {
        let mixed = [
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0xFF, 0xC4, 0x41, 0xC0, 99, 0x03, 0x44, 0x81, 0xC0, 17,
            0x03, 0x44, 0x81,
        ];
        assert_eq!(
            ChannelCipherSuites::parse_full_data(&mixed).collect::<Vec<_>>(),
            vec![CipherSuite::Id17]
        );

        let vendor_oem_then_17 = [
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0xFF, 0xC4, 0x41, 0xC0, 17, 0x03, 0x44, 0x81,
        ];
        assert_eq!(
            ChannelCipherSuites::parse_full_data(&vendor_oem_then_17).collect::<Vec<_>>(),
            vec![CipherSuite::Id17]
        );

        let with_truncated_tail = [0xC0, 3, 0x01, 0x41, 0x81, 0xC1, 0xAA];
        assert_eq!(
            ChannelCipherSuites::parse_full_data(&with_truncated_tail).collect::<Vec<_>>(),
            vec![CipherSuite::Id3]
        );
    }

    #[test]
    fn parse_records_rejects_truncated_unknown_and_mistagged_records() {
        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0]),
            Err(CipherSuiteRecordError::IncompleteRecord)
        );
        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0, 17, 0x03, 0x44]),
            Err(CipherSuiteRecordError::IncompleteRecord)
        );
        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC1]),
            Err(CipherSuiteRecordError::IncompleteRecord)
        );
        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC1, 0xAA, 0x47, 0x1A, 0x00, 0x03, 0x44]),
            Err(CipherSuiteRecordError::IncompleteRecord)
        );

        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC2, 0x00, 0x00, 0x00, 0x00]),
            Err(CipherSuiteRecordError::UnknownRecordMarker(0xC2))
        );

        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0, 17, 0xC0, 0x44, 0x81]),
            Err(CipherSuiteRecordError::InvalidAlgorithmTag {
                offset: 2,
                expected_tag: 0b00,
                actual_byte: 0xC0,
            })
        );
        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0, 17, 0x03, 0xC0, 0x81]),
            Err(CipherSuiteRecordError::InvalidAlgorithmTag {
                offset: 3,
                expected_tag: 0b01,
                actual_byte: 0xC0,
            })
        );
        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0, 17, 0x03, 0x44, 0xC0]),
            Err(CipherSuiteRecordError::InvalidAlgorithmTag {
                offset: 4,
                expected_tag: 0b10,
                actual_byte: 0xC0,
            })
        );

        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0, 17, 0x41, 0x44, 0x81]),
            Err(CipherSuiteRecordError::InvalidAlgorithmTag {
                offset: 2,
                expected_tag: 0b00,
                actual_byte: 0x41,
            })
        );
        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0, 17, 0x03, 0x81, 0x81]),
            Err(CipherSuiteRecordError::InvalidAlgorithmTag {
                offset: 3,
                expected_tag: 0b01,
                actual_byte: 0x81,
            })
        );
        assert_eq!(
            ChannelCipherSuites::parse_records(&[0xC0, 17, 0x03, 0x44, 0x41]),
            Err(CipherSuiteRecordError::InvalidAlgorithmTag {
                offset: 4,
                expected_tag: 0b10,
                actual_byte: 0x41,
            })
        );
    }

    #[test]
    fn cipher_suite_accessors() {
        let triples = [
            [0, 0, 0],
            [1, 0, 0],
            [1, 1, 0],
            [1, 1, 1],
            [1, 1, 2],
            [1, 1, 3],
            [2, 0, 0],
            [2, 2, 0],
            [2, 2, 1],
            [2, 2, 2],
            [2, 2, 3],
            [2, 3, 0],
            [2, 3, 1],
            [2, 3, 2],
            [2, 3, 3],
            [3, 0, 0],
            [3, 4, 0],
            [3, 4, 1],
            [3, 4, 2],
            [3, 4, 3],
        ];

        for (id, expected) in triples.into_iter().enumerate() {
            let suite = CipherSuite::from_id(id as u8).unwrap();
            assert_eq!(suite.id(), id as u8);
            assert_eq!(suite.into_suite(), expected);
            assert_eq!(suite.as_suite(), &expected);
            assert_eq!(u8::from(suite.authentication()), expected[0]);
            assert_eq!(u8::from(suite.integrity()), expected[1]);
            assert_eq!(u8::from(suite.confidentiality()), expected[2]);
            assert_eq!(CipherSuite::from_suite(expected), Some(suite));
        }
    }
}
