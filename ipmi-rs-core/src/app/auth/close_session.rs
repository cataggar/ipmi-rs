#![deny(missing_docs)]
//! IPMI Close Session command (IPMI v2.0 Revision 1.1, Section 22.19).

use std::num::{NonZeroU32, NonZeroU8};

use crate::connection::{CompletionErrorCode, IpmiCommand, Message, NetFn};

/// The Close Session command (App `0x3C`).
///
/// Asks the BMC to close an active session so that it can release the slot. The
/// session cannot be used after it has been closed.
///
/// When closing the current `ipmi-rs` RMCP connection, prefer `Rmcp::deactivate()`
/// (or `Rmcp::close()`). Sending a direct 4-byte [`CloseSession::by_id`] matching
/// the active session ID retires `Rmcp`'s active state automatically on success or
/// ambiguous post-send failure so `Drop` does not send a duplicate `Close Session`.
/// A 5-byte handle-based [`CloseSession::by_handle`] cannot be matched to the
/// current session without `Get Session Info` because an administrator may be
/// closing another session slot by handle, so closing the current session by
/// handle without calling `Rmcp::deactivate()` still triggers a `Drop` close.
///
/// Reference: IPMI v2.0 Revision 1.1, Section 22.19
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseSession {
    /// Close an active session by its 4-byte BMC-assigned session ID (non-zero).
    SessionId(NonZeroU32),
    /// Close an active session by its IPMI 2.0 1-byte session handle (`[0, 0, 0, 0, handle]`).
    SessionHandle(NonZeroU8),
}

impl CloseSession {
    /// Construct a Close Session request targeting a non-zero 4-byte session ID.
    pub const fn by_id(session_id: NonZeroU32) -> Self {
        Self::SessionId(session_id)
    }

    /// Construct a Close Session request targeting a non-zero 1-byte IPMI 2.0 session handle.
    pub const fn by_handle(session_handle: NonZeroU8) -> Self {
        Self::SessionHandle(session_handle)
    }
}

impl From<NonZeroU32> for CloseSession {
    fn from(session_id: NonZeroU32) -> Self {
        Self::SessionId(session_id)
    }
}

/// Errors that can occur when executing a [`CloseSession`] command (`App 0x3C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseSessionError {
    /// The BMC rejected the session ID (completion code `0x87`).
    ///
    /// The session may already have been closed, or the ID may not belong to a
    /// session on this BMC.
    InvalidSessionId,
    /// Completion code `0x88`: invalid session handle in request.
    InvalidSessionHandle,
    /// Successful Close Session response must have zero payload bytes.
    UnexpectedResponseLength(usize),
}

impl From<CloseSession> for Message {
    fn from(command: CloseSession) -> Self {
        let data = match command {
            CloseSession::SessionId(id) => id.get().to_le_bytes().to_vec(),
            CloseSession::SessionHandle(handle) => vec![0, 0, 0, 0, handle.get()],
        };
        Message::new_request(NetFn::App, 0x3C, data)
    }
}

impl IpmiCommand for CloseSession {
    type Output = ();
    type Error = CloseSessionError;

    fn handle_completion_code(
        completion_code: CompletionErrorCode,
        _data: &[u8],
    ) -> Option<Self::Error> {
        match completion_code {
            CompletionErrorCode::CommandSpecific(0x87) => Some(CloseSessionError::InvalidSessionId),
            CompletionErrorCode::CommandSpecific(0x88) => {
                Some(CloseSessionError::InvalidSessionHandle)
            }
            _ => None,
        }
    }

    fn parse_success_response(data: &[u8]) -> Result<Self::Output, Self::Error> {
        if data.is_empty() {
            Ok(())
        } else {
            Err(CloseSessionError::UnexpectedResponseLength(data.len()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_id() -> NonZeroU32 {
        NonZeroU32::new(0x0102_0304).expect("non-zero")
    }

    #[test]
    fn encodes_netfn_command_and_session_id() {
        let message = Message::from(CloseSession::from(session_id()));

        assert_eq!(message.netfn(), NetFn::App);
        assert_eq!(message.cmd(), 0x3C);
        assert_eq!(message.data(), &[0x04, 0x03, 0x02, 0x01]);
    }

    #[test]
    fn encodes_close_session_by_id_little_endian() {
        let id = NonZeroU32::new(0x1234_5678).unwrap();
        let cmd = CloseSession::by_id(id);
        assert_eq!(cmd, CloseSession::SessionId(id));

        let msg: Message = cmd.into();
        assert_eq!(msg.netfn_raw(), 0x06);
        assert_eq!(msg.cmd(), 0x3c);
        assert_eq!(msg.data(), [0x78, 0x56, 0x34, 0x12]);
    }

    #[test]
    fn encodes_close_session_by_handle() {
        let handle = NonZeroU8::new(0x2a).unwrap();
        let cmd = CloseSession::by_handle(handle);
        assert_eq!(cmd, CloseSession::SessionHandle(handle));

        let msg: Message = cmd.into();
        assert_eq!(msg.netfn_raw(), 0x06);
        assert_eq!(msg.cmd(), 0x3c);
        assert_eq!(msg.data(), [0x00, 0x00, 0x00, 0x00, 0x2a]);
    }

    #[test]
    fn parses_empty_success_response_and_rejects_extra_bytes() {
        assert_eq!(CloseSession::parse_success_response(&[]), Ok(()));
        assert_eq!(
            CloseSession::parse_success_response(&[0x00]),
            Err(CloseSessionError::UnexpectedResponseLength(1))
        );
        assert_eq!(
            CloseSession::parse_success_response(&[0x01, 0x02]),
            Err(CloseSessionError::UnexpectedResponseLength(2))
        );
    }

    #[test]
    fn maps_invalid_session_id() {
        assert_eq!(
            CloseSession::handle_completion_code(CompletionErrorCode::CommandSpecific(0x87), &[]),
            Some(CloseSessionError::InvalidSessionId)
        );
    }

    #[test]
    fn maps_command_specific_completion_codes() {
        assert_eq!(
            CloseSession::handle_completion_code(CompletionErrorCode::CommandSpecific(0x87), &[]),
            Some(CloseSessionError::InvalidSessionId)
        );
        assert_eq!(
            CloseSession::handle_completion_code(CompletionErrorCode::CommandSpecific(0x88), &[]),
            Some(CloseSessionError::InvalidSessionHandle)
        );
        assert_eq!(
            CloseSession::handle_completion_code(CompletionErrorCode::CommandSpecific(0x89), &[]),
            None
        );
        assert_eq!(
            CloseSession::handle_completion_code(CompletionErrorCode::try_from(0xd4).unwrap(), &[]),
            None
        );
    }
}
