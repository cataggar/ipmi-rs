#![deny(missing_docs)]
//! IPMI Set Session Privilege Level command (IPMI v2.0 Revision 1.1, Section 22.18).

use crate::connection::{CompletionErrorCode, IpmiCommand, Message, NetFn};

use super::PrivilegeLevel;

/// Privilege level requested in a [`SetSessionPrivilegeLevel`] command (IPMI v2.0 §22.18, Table 22-23).
///
/// Value `0x01` (`Callback`) is reserved in requests (a session activated at a
/// maximum privilege level of Callback stays at Callback and cannot be changed)
/// and is therefore unrepresentable here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedPrivilegeLevel {
    /// `0x00`: Do not change privilege level; return the session's present privilege level.
    Present,
    /// `0x02`: User level.
    User,
    /// `0x03`: Operator level.
    Operator,
    /// `0x04`: Administrator level.
    Administrator,
    /// `0x05`: OEM Proprietary level.
    OemProprietary,
}

/// Error returned when attempting to convert [`PrivilegeLevel::Callback`] into
/// [`RequestedPrivilegeLevel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservedCallbackPrivilegeError;

impl core::fmt::Display for ReservedCallbackPrivilegeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(
            "Callback privilege level (0x01) is reserved in Set Session Privilege Level requests",
        )
    }
}

impl std::error::Error for ReservedCallbackPrivilegeError {}

impl RequestedPrivilegeLevel {
    /// Returns the corresponding [`PrivilegeLevel`], or `None` for
    /// [`RequestedPrivilegeLevel::Present`].
    pub const fn as_privilege_level(self) -> Option<PrivilegeLevel> {
        match self {
            Self::Present => None,
            Self::User => Some(PrivilegeLevel::User),
            Self::Operator => Some(PrivilegeLevel::Operator),
            Self::Administrator => Some(PrivilegeLevel::Administrator),
            Self::OemProprietary => Some(PrivilegeLevel::OemProperietary),
        }
    }
}

impl From<RequestedPrivilegeLevel> for u8 {
    fn from(value: RequestedPrivilegeLevel) -> Self {
        match value {
            RequestedPrivilegeLevel::Present => 0x00,
            RequestedPrivilegeLevel::User => 0x02,
            RequestedPrivilegeLevel::Operator => 0x03,
            RequestedPrivilegeLevel::Administrator => 0x04,
            RequestedPrivilegeLevel::OemProprietary => 0x05,
        }
    }
}

impl TryFrom<u8> for RequestedPrivilegeLevel {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Present),
            0x02 => Ok(Self::User),
            0x03 => Ok(Self::Operator),
            0x04 => Ok(Self::Administrator),
            0x05 => Ok(Self::OemProprietary),
            _ => Err(()),
        }
    }
}

impl TryFrom<PrivilegeLevel> for RequestedPrivilegeLevel {
    type Error = ReservedCallbackPrivilegeError;

    fn try_from(value: PrivilegeLevel) -> Result<Self, Self::Error> {
        match value {
            PrivilegeLevel::Callback => Err(ReservedCallbackPrivilegeError),
            PrivilegeLevel::User => Ok(Self::User),
            PrivilegeLevel::Operator => Ok(Self::Operator),
            PrivilegeLevel::Administrator => Ok(Self::Administrator),
            PrivilegeLevel::OemProperietary => Ok(Self::OemProprietary),
        }
    }
}

/// The Set Session Privilege Level command (App `0x3B`).
///
/// A session starts at User level when it is activated; the maximum privilege
/// negotiated during session activation is only a ceiling. This command sets
/// the active operating privilege level of the current IPMI 1.5 or RMCP+
/// (IPMI 2.0) session, up to that negotiated maximum, or queries the present
/// privilege level via [`SetSessionPrivilegeLevel::present`].
///
/// Reference: IPMI v2.0 Revision 1.1, Section 22.18, Table 22-23
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetSessionPrivilegeLevel {
    /// The privilege level that this command requests.
    pub privilege_level: RequestedPrivilegeLevel,
}

impl SetSessionPrivilegeLevel {
    /// Creates a Set Session Privilege Level request for `privilege_level`.
    pub const fn new(privilege_level: RequestedPrivilegeLevel) -> Self {
        Self { privilege_level }
    }

    /// Creates a request (`0x00`) that returns the session's present privilege
    /// level without changing it.
    pub const fn present() -> Self {
        Self {
            privilege_level: RequestedPrivilegeLevel::Present,
        }
    }
}

impl From<SetSessionPrivilegeLevel> for Message {
    fn from(value: SetSessionPrivilegeLevel) -> Self {
        Message::new_request(NetFn::App, 0x3B, vec![u8::from(value.privilege_level)])
    }
}

impl IpmiCommand for SetSessionPrivilegeLevel {
    type Output = PrivilegeLevel;

    type Error = SetSessionPrivilegeLevelError;

    fn handle_completion_code(
        completion_code: CompletionErrorCode,
        _data: &[u8],
    ) -> Option<Self::Error> {
        match completion_code {
            CompletionErrorCode::CommandSpecific(0x80) => {
                Some(SetSessionPrivilegeLevelError::LevelNotAvailableForUser)
            }
            CompletionErrorCode::CommandSpecific(0x81) => {
                Some(SetSessionPrivilegeLevelError::ExceedsPrivilegeLimit)
            }
            CompletionErrorCode::CommandSpecific(0x82) => {
                Some(SetSessionPrivilegeLevelError::CannotDisableUserLevelAuthentication)
            }
            _ => None,
        }
    }

    fn parse_success_response(data: &[u8]) -> Result<Self::Output, Self::Error> {
        if data.is_empty() {
            return Err(SetSessionPrivilegeLevelError::NotEnoughData);
        }
        let [level] = *data else {
            return Err(SetSessionPrivilegeLevelError::UnexpectedResponseLength(
                data.len(),
            ));
        };
        if level & 0xf0 != 0 {
            return Err(SetSessionPrivilegeLevelError::InvalidLevel(level));
        }

        PrivilegeLevel::try_from(level)
            .map_err(|_| SetSessionPrivilegeLevelError::InvalidLevel(level))
    }
}

/// Errors that can occur when executing a [`SetSessionPrivilegeLevel`] command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetSessionPrivilegeLevelError {
    /// The response did not contain the current privilege level.
    NotEnoughData,
    /// A successful response contained unexpected extra trailing bytes.
    UnexpectedResponseLength(usize),
    /// The BMC returned an unknown privilege level or nonzero reserved bits.
    InvalidLevel(u8),
    /// The requested level is not available for this user (completion code
    /// `0x80`).
    LevelNotAvailableForUser,
    /// The requested level exceeds the channel and/or user privilege limit
    /// (completion code `0x81`).
    ExceedsPrivilegeLimit,
    /// The BMC does not allow disabling User Level authentication (completion
    /// code `0x82`).
    CannotDisableUserLevelAuthentication,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_each_requested_privilege_level() {
        let levels = [
            (RequestedPrivilegeLevel::Present, 0x00),
            (RequestedPrivilegeLevel::User, 0x02),
            (RequestedPrivilegeLevel::Operator, 0x03),
            (RequestedPrivilegeLevel::Administrator, 0x04),
            (RequestedPrivilegeLevel::OemProprietary, 0x05),
        ];

        for (level, expected) in levels {
            let command = SetSessionPrivilegeLevel::new(level);
            let message = Message::from(command);

            assert_eq!(message.netfn(), NetFn::App);
            assert_eq!(message.cmd(), 0x3B);
            assert_eq!(message.data(), &[expected]);
        }

        let present_cmd = SetSessionPrivilegeLevel::present();
        assert_eq!(
            present_cmd,
            SetSessionPrivilegeLevel::new(RequestedPrivilegeLevel::Present)
        );
        let present_msg = Message::from(present_cmd);
        assert_eq!(present_msg.netfn(), NetFn::App);
        assert_eq!(present_msg.cmd(), 0x3B);
        assert_eq!(present_msg.data(), &[0x00]);
    }

    #[test]
    fn try_from_privilege_level_rejects_callback_and_accepts_others() {
        let err = RequestedPrivilegeLevel::try_from(PrivilegeLevel::Callback).unwrap_err();
        assert_eq!(err, ReservedCallbackPrivilegeError);
        assert!(!err.to_string().is_empty());

        let cases = [
            (PrivilegeLevel::User, RequestedPrivilegeLevel::User),
            (PrivilegeLevel::Operator, RequestedPrivilegeLevel::Operator),
            (
                PrivilegeLevel::Administrator,
                RequestedPrivilegeLevel::Administrator,
            ),
            (
                PrivilegeLevel::OemProperietary,
                RequestedPrivilegeLevel::OemProprietary,
            ),
        ];

        for (level, expected) in cases {
            assert_eq!(RequestedPrivilegeLevel::try_from(level), Ok(expected));
        }
    }

    #[test]
    fn try_from_u8_accepts_valid_and_rejects_reserved_or_invalid() {
        let valid = [
            (0x00, RequestedPrivilegeLevel::Present),
            (0x02, RequestedPrivilegeLevel::User),
            (0x03, RequestedPrivilegeLevel::Operator),
            (0x04, RequestedPrivilegeLevel::Administrator),
            (0x05, RequestedPrivilegeLevel::OemProprietary),
        ];

        for (byte, expected) in valid {
            assert_eq!(RequestedPrivilegeLevel::try_from(byte), Ok(expected));
            assert_eq!(u8::from(expected), byte);
        }

        for invalid in [0x01, 0x06, 0x0F, 0x10, 0x80, 0x82, 0xFF] {
            assert_eq!(RequestedPrivilegeLevel::try_from(invalid), Err(()));
        }
    }

    #[test]
    fn as_privilege_level_maps_all_variants() {
        assert_eq!(RequestedPrivilegeLevel::Present.as_privilege_level(), None);
        assert_eq!(
            RequestedPrivilegeLevel::User.as_privilege_level(),
            Some(PrivilegeLevel::User)
        );
        assert_eq!(
            RequestedPrivilegeLevel::Operator.as_privilege_level(),
            Some(PrivilegeLevel::Operator)
        );
        assert_eq!(
            RequestedPrivilegeLevel::Administrator.as_privilege_level(),
            Some(PrivilegeLevel::Administrator)
        );
        assert_eq!(
            RequestedPrivilegeLevel::OemProprietary.as_privilege_level(),
            Some(PrivilegeLevel::OemProperietary)
        );
    }

    #[test]
    fn parses_the_current_privilege_level() {
        let level = SetSessionPrivilegeLevel::parse_success_response(&[0x04]).unwrap();

        assert_eq!(level, PrivilegeLevel::Administrator);
        assert_eq!(
            SetSessionPrivilegeLevel::parse_success_response(&[0x01]),
            Ok(PrivilegeLevel::Callback)
        );
        assert_eq!(
            SetSessionPrivilegeLevel::parse_success_response(&[0x02]),
            Ok(PrivilegeLevel::User)
        );
    }

    #[test]
    fn rejects_a_short_response() {
        let error = SetSessionPrivilegeLevel::parse_success_response(&[]).unwrap_err();

        assert_eq!(error, SetSessionPrivilegeLevelError::NotEnoughData);
    }

    #[test]
    fn rejects_an_invalid_privilege_level() {
        let error = SetSessionPrivilegeLevel::parse_success_response(&[0x00]).unwrap_err();

        assert_eq!(error, SetSessionPrivilegeLevelError::InvalidLevel(0x00));
        assert_eq!(
            SetSessionPrivilegeLevel::parse_success_response(&[0x06]),
            Err(SetSessionPrivilegeLevelError::InvalidLevel(0x06))
        );
        assert_eq!(
            SetSessionPrivilegeLevel::parse_success_response(&[0x84]),
            Err(SetSessionPrivilegeLevelError::InvalidLevel(0x84))
        );
        assert_eq!(
            SetSessionPrivilegeLevel::parse_success_response(&[0x04, 0x04]),
            Err(SetSessionPrivilegeLevelError::UnexpectedResponseLength(2))
        );
    }

    #[test]
    fn maps_command_specific_completion_codes() {
        let cases = [
            (
                0x80,
                SetSessionPrivilegeLevelError::LevelNotAvailableForUser,
            ),
            (0x81, SetSessionPrivilegeLevelError::ExceedsPrivilegeLimit),
            (
                0x82,
                SetSessionPrivilegeLevelError::CannotDisableUserLevelAuthentication,
            ),
        ];

        for (code, expected) in cases {
            assert_eq!(
                SetSessionPrivilegeLevel::handle_completion_code(
                    CompletionErrorCode::CommandSpecific(code),
                    &[],
                ),
                Some(expected)
            );
        }
        assert_eq!(
            SetSessionPrivilegeLevel::handle_completion_code(
                CompletionErrorCode::CommandSpecific(0x83),
                &[],
            ),
            None
        );
        assert_eq!(
            SetSessionPrivilegeLevel::handle_completion_code(
                CompletionErrorCode::try_from(0xd4).unwrap(),
                &[],
            ),
            None
        );
    }
}
