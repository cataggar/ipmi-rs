use crate::app::auth::{ChannelCipherSuites, CipherSuiteRecordError};

use super::CipherSuite;

/// Errors in the channel's advertised cipher-suite records.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CipherSuiteListError {
    /// A cipher-suite record was split or truncated.
    IncompleteRecord,
    /// The BMC returned an unrecognized record marker.
    UnknownRecord(u8),
    /// A cipher-suite record carried a reserved, mismatched, or out-of-order algorithm category tag.
    InvalidAlgorithmTag {
        /// Byte offset within the concatenated cipher-suite record bytes.
        offset: usize,
        /// Actual wire byte encountered.
        byte: u8,
    },
    /// A suite ID was advertised with algorithms different from its definition.
    MismatchedAlgorithms(CipherSuite),
    /// Retained for compatibility; list index `0x3F` (64 full pages / `1024` bytes) is now
    /// accepted as the protocol maximum per IPMI v2.0 Revision 1.1 (§22.15, Table 22-17) when
    /// record boundaries are complete, and [`Self::IncompleteRecord`] is returned if truncated at
    /// byte `1024`.
    IncompleteList,
}

impl From<CipherSuiteRecordError> for CipherSuiteListError {
    fn from(error: CipherSuiteRecordError) -> Self {
        match error {
            CipherSuiteRecordError::IncompleteRecord => Self::IncompleteRecord,
            CipherSuiteRecordError::UnknownRecordMarker(marker) => Self::UnknownRecord(marker),
            CipherSuiteRecordError::InvalidAlgorithmTag {
                offset,
                actual_byte,
                ..
            } => Self::InvalidAlgorithmTag {
                offset,
                byte: actual_byte,
            },
        }
    }
}

pub(super) fn select_best(data: &[u8]) -> Result<Option<CipherSuite>, CipherSuiteListError> {
    let records = ChannelCipherSuites::parse_records(data)?;
    let mut found_3 = false;
    let mut found_17 = false;

    for record in records {
        if let Some(suite @ (CipherSuite::Id3 | CipherSuite::Id17)) = record.standard_cipher_suite()
        {
            if record.algorithms() != Some(suite.into_suite()) {
                return Err(CipherSuiteListError::MismatchedAlgorithms(suite));
            }
            found_3 |= suite == CipherSuite::Id3;
            found_17 |= suite == CipherSuite::Id17;
        }
    }

    Ok(if found_17 {
        Some(CipherSuite::Id17)
    } else if found_3 {
        Some(CipherSuite::Id3)
    } else {
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chooses_only_supported_secure_suites() {
        let three = [0xc0, 3, 1, 1, 1];
        let seventeen = [0xc0, 17, 3, 4, 1];
        assert_eq!(select_best(&three), Ok(Some(CipherSuite::Id3)));
        assert_eq!(
            select_best(&[three, seventeen].concat()),
            Ok(Some(CipherSuite::Id17))
        );
        assert_eq!(
            select_best(&[seventeen, three].concat()),
            Ok(Some(CipherSuite::Id17))
        );
        assert_eq!(select_best(&[0xc0, 1, 1, 0, 0]), Ok(None));
        assert_eq!(select_best(&[0xc1, 17, 0, 0, 0, 3, 4, 1]), Ok(None));
    }

    #[test]
    fn selects_suite_17_after_oem_record_and_accepts_tagged_algorithm_bytes() {
        let tagged_17 = [0xC0, 17, 0x03, 0x44, 0x81];
        assert_eq!(select_best(&tagged_17), Ok(Some(CipherSuite::Id17)));
        assert_eq!(
            select_best(&[0xC0, 17, 0x03, 0x04, 0x81]),
            Ok(Some(CipherSuite::Id17))
        );
        assert_eq!(
            select_best(&[0xC0, 17, 0x03, 0x44, 0x01]),
            Ok(Some(CipherSuite::Id17))
        );

        let oem_then_tagged_17 = [
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0x03, 0x44, 0x81, 0xC0, 17, 0x03, 0x44, 0x81,
        ];
        assert_eq!(
            select_best(&oem_then_tagged_17),
            Ok(Some(CipherSuite::Id17))
        );

        let oem_untagged_conf_then_17 = [
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0x03, 0x44, 0x01, 0xC0, 17, 0x03, 0x44, 0x81,
        ];
        assert_eq!(
            select_best(&oem_untagged_conf_then_17),
            Ok(Some(CipherSuite::Id17))
        );

        let oem_fallback_then_17 = [
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0x03, 0x41, 0x44, 0xC0, 17, 0x03, 0x44, 0x81,
        ];
        assert_eq!(
            select_best(&oem_fallback_then_17),
            Ok(Some(CipherSuite::Id17))
        );

        let vendor_oem_then_17 = [
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0xFF, 0xC4, 0x41, 0xC0, 17, 0x03, 0x44, 0x81,
        ];
        assert_eq!(
            select_best(&vendor_oem_then_17),
            Ok(Some(CipherSuite::Id17))
        );

        let multi_algo_records_then_17 = [
            0xC0, 2, 0x01, 0x41, 0x44, 0x80, // multi-integrity standard record (ID 2)
            0xC0, 12, 0x02, 0x43, 0x81, 0x82, // multi-confidentiality standard record (ID 12)
            0xC1, 0xAA, 0x47, 0x1A, 0x00, 0x03, 0x41, 0x44, 0x80, 0x81, // multi-algo OEM
            0xC0, 17, 0x03, 0x44, 0x81, // standard Suite 17
        ];
        assert_eq!(
            select_best(&multi_algo_records_then_17),
            Ok(Some(CipherSuite::Id17))
        );
    }

    #[test]
    fn malformed_and_substituted_records_fail_closed() {
        assert_eq!(
            select_best(&[0xc0, 17, 1, 4, 1]),
            Err(CipherSuiteListError::MismatchedAlgorithms(
                CipherSuite::Id17
            ))
        );
        assert_eq!(
            select_best(&[0xc0, 17, 0x03, 0x44, 0x41, 0x81]),
            Err(CipherSuiteListError::MismatchedAlgorithms(
                CipherSuite::Id17
            ))
        );
        assert_eq!(
            select_best(&[0xc0, 17, 0x03, 0x44, 0x81, 0x82]),
            Err(CipherSuiteListError::MismatchedAlgorithms(
                CipherSuite::Id17
            ))
        );
        assert_eq!(
            select_best(&[0xc0, 3, 0x01, 0x41, 0x44, 0x81]),
            Err(CipherSuiteListError::MismatchedAlgorithms(CipherSuite::Id3))
        );
        assert_eq!(
            select_best(&[0xc0, 3, 1]),
            Err(CipherSuiteListError::IncompleteRecord)
        );
        assert_eq!(
            select_best(&[0xc1, 0xaa, 0x47, 0x1a, 0x00, 0xff, 0xff]),
            Err(CipherSuiteListError::IncompleteRecord)
        );
        assert_eq!(
            select_best(&[0xc0, 17, 0x03, 0x44, 0xc1]),
            Err(CipherSuiteListError::IncompleteRecord)
        );
        assert_eq!(
            select_best(&[0xc0, 2, 0x01, 0x41, 0x44, 0xc0, 17, 0x03, 0x44, 0x81]),
            Err(CipherSuiteListError::IncompleteRecord)
        );
        assert_eq!(
            select_best(&[0xc2]),
            Err(CipherSuiteListError::UnknownRecord(0xc2))
        );
        assert_eq!(
            select_best(&[0xc0, 17, 0x43, 0x44, 0x81]),
            Err(CipherSuiteListError::InvalidAlgorithmTag {
                offset: 2,
                byte: 0x43,
            })
        );
        assert_eq!(
            select_best(&[0xc0, 17, 0x03, 0x84, 0x81]),
            Err(CipherSuiteListError::InvalidAlgorithmTag {
                offset: 3,
                byte: 0x84,
            })
        );
        assert_eq!(
            select_best(&[0xc0, 17, 0x03, 0x44, 0xc2]),
            Err(CipherSuiteListError::InvalidAlgorithmTag {
                offset: 4,
                byte: 0xc2,
            })
        );
        assert_eq!(
            select_best(&[0xc0, 17, 0x03, 0x44, 0x81, 0x41]),
            Err(CipherSuiteListError::InvalidAlgorithmTag {
                offset: 5,
                byte: 0x41,
            })
        );
        assert_eq!(
            select_best(&[0xc0, 17, 0x03, 0x44, 0x41, 0x01]),
            Err(CipherSuiteListError::InvalidAlgorithmTag {
                offset: 5,
                byte: 0x01,
            })
        );
        assert_eq!(
            select_best(&[0xc0, 17, 0x03, 0x44, 0x81, 0x01]),
            Err(CipherSuiteListError::InvalidAlgorithmTag {
                offset: 5,
                byte: 0x01,
            })
        );
        assert_eq!(
            select_best(&[0xc1, 0xaa, 0x47, 0x1a, 0x00, 0x03, 0x41, 0x44, 0x42]),
            Err(CipherSuiteListError::IncompleteRecord)
        );
    }
}
