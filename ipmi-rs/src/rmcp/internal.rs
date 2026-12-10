// LE = least significant byte first = IPMI
// BE = most significant byte first = RMCP/ASF

use std::{
    io::ErrorKind,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    num::NonZeroU32,
    time::{Duration, Instant},
};

use crate::{
    app::auth::{
        CipherSuite, CloseSession, GetChannelAuthenticationCapabilities, GetChannelCipherSuites,
        PrivilegeLevel, RequestedPrivilegeLevel, SetSessionPrivilegeLevel,
    },
    connection::{
        Address, Channel, IpmbTarget, IpmiConnection, LogicalUnit, NetFn, Request,
        RequestTargetAddress, Response,
    },
};

use super::{
    checksum::Checksum,
    socket::{count_unrelated, recv_datagram, TransportPolicy},
    v1_5::State as V1_5State,
    v2_0::State as V2_0State,
    ASFMessage, ASFMessageType, ActivationError, CipherSuitePolicy, RmcpHeader, RmcpIpmiError,
    RmcpIpmiReceiveError, RmcpIpmiSendError, RmcpType, SessionConfig,
};

pub(super) const CLEANUP_WAIT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy)]
struct ExpectedReply {
    sequence: u8,
    netfn: u8,
    cmd: u8,
    responder_addr: u8,
    responder_lun: LogicalUnit,
    requestor_addr: u8,
    requestor_lun: LogicalUnit,
}

#[derive(Debug, Clone)]
pub struct PendingRequest {
    final_reply: ExpectedReply,
    send_acks: [Option<ExpectedReply>; 2],
    acked: [bool; 2],
    poll: Option<ExpectedReply>,
    deferred: Option<Response>,
    queue_channel: u8,
    queue_available: bool,
    pub deadline: Instant,
    poll_blocked: bool,
}

#[derive(Debug, Clone)]
pub struct IpmbState {
    pub ipmb_sequence: u8,
    pub responder_addr: u8,
    pub requestor_addr: u8,
    pub requestor_lun: LogicalUnit,
    pub pending: Option<PendingRequest>,
    // Never reuse a sequence within this session: late IPMB replies can arrive
    // after a request has timed out, even if a different request is pending.
    retired_sequences: [bool; 64],
    get_message_supported: bool,
    reserved_sequences: Option<usize>,
    teardown_reserved: bool,
}

impl Default for IpmbState {
    fn default() -> Self {
        Self {
            responder_addr: 0x20,
            requestor_addr: 0x81,
            requestor_lun: LogicalUnit::Zero,
            ipmb_sequence: 0,
            pending: None,
            retired_sequences: [false; 64],
            get_message_supported: true,
            reserved_sequences: None,
            teardown_reserved: false,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Unbound {
    address: SocketAddr,
    policy: TransportPolicy,
}

#[derive(Debug)]
pub struct Inactive {
    socket: UdpSocket,
    policy: TransportPolicy,
}

#[derive(Debug)]
pub enum Active {
    V1_5(V1_5State),
    V2_0(V2_0State),
}

#[derive(Debug, Clone)]
pub(super) struct RmcpWithState<T> {
    state: T,
    healthy: bool,
    pending_bmc_reset: bool,
    pending_self_close: Option<bool>,
    session_closed: bool,
}

impl RmcpWithState<Active> {
    pub(super) fn is_rmcp_plus(&self) -> bool {
        matches!(self.state(), Active::V2_0(_))
    }

    pub(super) fn is_healthy(&self) -> bool {
        self.healthy
    }

    pub(super) fn is_session_closed(&self) -> bool {
        self.session_closed
    }

    pub(super) fn mark_unhealthy(&mut self) {
        self.healthy = false;
        self.pending_bmc_reset = false;
        self.pending_self_close = None;
    }

    pub(super) fn session_id(&self) -> Option<NonZeroU32> {
        match self.state() {
            Active::V1_5(state) => state.session_id(),
            Active::V2_0(state) => Some(state.session_id()),
        }
    }

    pub(super) fn active_privilege(&self) -> Option<PrivilegeLevel> {
        match self.state() {
            Active::V1_5(state) => state.active_privilege(),
            Active::V2_0(state) => state.active_privilege(),
        }
    }

    pub(super) fn set_active_privilege(&mut self, privilege: Option<PrivilegeLevel>) {
        match self.state_mut() {
            Active::V1_5(state) => state.set_active_privilege(privilege),
            Active::V2_0(state) => state.set_active_privilege(privilege),
        }
    }

    pub(super) fn reserve_teardown_sequence(&mut self) {
        match self.state_mut() {
            Active::V1_5(state) => state.reserve_teardown_sequence(),
            Active::V2_0(state) => state.reserve_teardown_sequence(),
        }
    }

    pub(super) fn prepare_for_teardown(&mut self) {
        self.pending_bmc_reset = false;
        self.pending_self_close = None;
        match self.state_mut() {
            Active::V1_5(state) => state.prepare_for_teardown(),
            Active::V2_0(state) => state.prepare_for_teardown(),
        }
    }

    fn responder_addr(&self) -> u8 {
        match self.state() {
            Active::V1_5(state) => state.responder_addr(),
            Active::V2_0(state) => state.responder_addr(),
        }
    }

    fn targets_local_bmc(&self, request: &Request) -> bool {
        let responder_addr = self.responder_addr();
        match request.target() {
            RequestTargetAddress::Bmc(_) => true,
            RequestTargetAddress::BmcOrIpmb(Address(addr), channel, _) => {
                addr == responder_addr && matches!(channel, Channel::Current | Channel::Primary)
            }
            RequestTargetAddress::Bridged { .. } => false,
        }
    }

    fn targets_bmc_reset(&self, request: &Request) -> bool {
        self.targets_local_bmc(request)
            && request.netfn() == NetFn::App
            && matches!(request.cmd(), 0x02 | 0x03)
    }

    fn targets_local_bmc_lun0(&self, request: &Request) -> bool {
        let responder_addr = self.responder_addr();
        match request.target() {
            RequestTargetAddress::Bmc(LogicalUnit::Zero) => true,
            RequestTargetAddress::BmcOrIpmb(Address(addr), channel, LogicalUnit::Zero) => {
                addr == responder_addr && matches!(channel, Channel::Current | Channel::Primary)
            }
            RequestTargetAddress::Bmc(_)
            | RequestTargetAddress::BmcOrIpmb(_, _, _)
            | RequestTargetAddress::Bridged { .. } => false,
        }
    }

    pub(super) fn targets_own_close_session(&self, request: &Request) -> bool {
        let Some(active_id) = self.session_id() else {
            return false;
        };
        // Only 4-byte ID-based Close Session (IPMI v2.0 Revision 1.1, §22.19)
        // targeting BMC LUN 0 can be unambiguously matched to this session. A
        // 5-byte handle-based request (`[0, 0, 0, 0, handle]`) may target
        // another session slot.
        self.targets_local_bmc_lun0(request)
            && request.netfn() == NetFn::App
            && request.cmd() == 0x3c
            && request.data().len() == 4
            && u32::from_le_bytes(request.data()[..4].try_into().expect("checked len"))
                == active_id.get()
    }

    pub(super) fn close_bounded_best_effort(&mut self, max_wait: Duration) {
        if !self.is_healthy() {
            return;
        }
        self.mark_unhealthy();
        let Some(session_id) = self.session_id() else {
            return;
        };
        self.prepare_for_teardown();
        let old_policy = self.state_mut().socket_mut().begin_cleanup(max_wait);
        let _ = crate::Ipmi::new(&mut *self).send_recv(CloseSession::by_id(session_id));
        self.state_mut().socket_mut().end_cleanup(old_policy);
    }

    pub(super) fn ipmb_sequence_budget(&self) -> usize {
        match self.state() {
            Active::V1_5(state) => state.ipmb_sequence_budget(),
            Active::V2_0(state) => state.ipmb_sequence_budget(),
        }
    }

    pub(super) fn reserve_ipmb_sequences(&mut self, minimum: usize) -> bool {
        match self.state_mut() {
            Active::V1_5(state) => state.reserve_ipmb_sequences(minimum),
            Active::V2_0(state) => state.reserve_ipmb_sequences(minimum),
        }
    }

    pub(super) fn release_ipmb_sequences(&mut self) {
        match self.state_mut() {
            Active::V1_5(state) => state.release_ipmb_sequences(),
            Active::V2_0(state) => state.release_ipmb_sequences(),
        }
    }
}

impl Active {
    pub(super) fn socket_mut(&mut self) -> &mut super::socket::RmcpIpmiSocket {
        match self {
            Active::V1_5(state) => state.socket_mut(),
            Active::V2_0(state) => &mut state.socket,
        }
    }
}

impl<T> RmcpWithState<T> {
    fn new_state(state: T, healthy: bool) -> Self {
        Self {
            state,
            healthy,
            pending_bmc_reset: false,
            pending_self_close: None,
            session_closed: false,
        }
    }

    fn state(&self) -> &T {
        &self.state
    }

    pub(super) fn state_mut(&mut self) -> &mut T {
        &mut self.state
    }
}

#[cfg(test)]
impl RmcpWithState<Active> {
    pub(super) fn from_active(state: Active) -> Self {
        Self::new_state(state, true)
    }
}

impl RmcpWithState<Unbound> {
    pub(super) fn address(&self) -> SocketAddr {
        self.state.address
    }

    pub fn new<R: ToSocketAddrs + core::fmt::Debug>(
        remote: R,
        timeout: Duration,
    ) -> std::io::Result<Self> {
        let address = remote.to_socket_addrs()?.next().ok_or_else(|| {
            std::io::Error::new(
                ErrorKind::NotFound,
                format!("Could not resolve any addresses for {remote:?}"),
            )
        })?;

        Ok(Self::new_state(
            Unbound {
                address,
                policy: TransportPolicy::new(timeout),
            },
            false,
        ))
    }

    pub fn bind(&self) -> Result<RmcpWithState<Inactive>, std::io::Error> {
        let addr = &self.state().address;

        log::debug!("Binding socket...");
        let bind_addr: SocketAddr = match addr {
            SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
            SocketAddr::V6(_) => ([0u16; 8], 0).into(),
        };
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_write_timeout(Some(
            self.state()
                .policy
                .deadline()
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250))
                .max(Duration::from_millis(1)),
        ))?;
        log::debug!("Opening connection to {:?}", addr);
        socket.connect(addr)?;

        Ok(RmcpWithState::new_state(
            Inactive {
                socket,
                policy: self.state().policy.clone(),
            },
            false,
        ))
    }

    pub fn policy(&self) -> &TransportPolicy {
        &self.state.policy
    }

    pub fn policy_mut(&mut self) -> &mut TransportPolicy {
        &mut self.state.policy
    }
}

impl RmcpWithState<Inactive> {
    pub(super) fn into_parts(self) -> (UdpSocket, TransportPolicy) {
        (self.state.socket, self.state.policy)
    }

    pub fn activate(
        self,
        rmcp_plus: bool,
        suite_policy: Option<CipherSuitePolicy>,
        config: SessionConfig<'_>,
    ) -> Result<RmcpWithState<Active>, ActivationError> {
        let SessionConfig {
            username,
            password,
            kg,
            privilege: privilege_level,
            provider,
            ..
        } = config;
        let message_tag = 0xC8;

        let ping_header = RmcpHeader::new_asf(0xFF);

        let ping = ASFMessage {
            message_tag,
            message_type: ASFMessageType::Ping,
        };

        log::debug!("Starting RMCP activation sequence");

        let Inactive { socket, policy } = self.state;
        let deadline = policy.deadline();
        if policy.cancellation.is_cancelled() {
            return Err(ActivationError::PongReceive(
                RmcpIpmiReceiveError::Cancelled,
            ));
        }

        // NOTE(unwrap): This cannot fail.
        let ping_bytes = ping_header.write_infallible(|buffer| {
            ping.write_data(buffer);
        });

        socket
            .send(&ping_bytes)
            .map_err(ActivationError::PingSend)?;

        let mut buf = [0u8; super::socket::MAX_DATAGRAM + 1];
        let received = recv_datagram(&socket, &mut buf, deadline, &policy)
            .map_err(ActivationError::PongReceive)?;

        let (pong_header, pong_data) =
            RmcpHeader::from_bytes(&mut buf[..received]).map_err(|_| ActivationError::PongRead)?;

        let (supported_entities, _) = if pong_header.class().ty == RmcpType::Asf {
            let message = ASFMessage::from_bytes(pong_data).ok_or(ActivationError::PongRead)?;

            if message.message_tag != message_tag {
                return Err(ActivationError::PongRead);
            }

            if let ASFMessageType::Pong {
                supported_entities,
                supported_interactions,
                ..
            } = message.message_type
            {
                (supported_entities, supported_interactions)
            } else {
                return Err(ActivationError::PongRead);
            }
        } else {
            return Err(ActivationError::PongRead);
        };

        if !supported_entities.ipmi {
            return Err(ActivationError::IpmiNotSupported);
        }

        let new_state = V1_5State::new(socket, policy, Some(deadline));

        let mut ipmi = crate::Ipmi::new(new_state);

        log::debug!("Obtaining channel authentication capabilities");

        let authentication_caps = match ipmi.send_recv(GetChannelAuthenticationCapabilities::new(
            Channel::Current,
            privilege_level,
        )) {
            Ok(v) => v,
            Err(e) => return Err(ActivationError::GetChannelAuthenticationCapabilities(e)),
        };

        log::debug!("Authentication capabilities: {:?}", authentication_caps);

        let mut active = if authentication_caps.ipmi2_connections_supported && rmcp_plus {
            let suite = match suite_policy {
                Some(CipherSuitePolicy::Exact(suite)) => suite,
                Some(CipherSuitePolicy::BestAvailable) => {
                    // GetChannelAuthenticationCapabilities (0x38) has already completed with no
                    // pending request. Reset the pre-session IPMB sequence state so all 64
                    // six-bit sequences are available for list indices 0x00..=0x3F
                    // (IPMI v2.0 Revision 1.1, §22.15, Table 22-17).
                    ipmi.inner_mut().reset_presession_ipmb_sequences();
                    let mut records = Vec::new();
                    for index in 0..64 {
                        let block = ipmi
                            .send_recv(
                                GetChannelCipherSuites::new(Channel::Current, index)
                                    .expect("index is within the protocol limit"),
                            )
                            .map_err(ActivationError::GetChannelCipherSuites)?;
                        let last_page = block.len() < 16;
                        records.extend_from_slice(&block);
                        if last_page {
                            break;
                        }
                    }
                    super::cipher_policy::select_best(&records)
                        .map_err(ActivationError::InvalidCipherSuiteList)?
                        .ok_or(ActivationError::NoSupportedCipherSuite)?
                }
                None => CipherSuite::Id3,
            };
            let username = username.unwrap_or("");
            if username.len() > 16 {
                return Err(ActivationError::InvalidUsername);
            }
            let username =
                super::v2_0::Username::new(username).ok_or(ActivationError::InvalidUsername)?;

            let socket = ipmi.release();

            let res = V2_0State::activate(
                socket,
                Some(privilege_level),
                &username,
                password.unwrap_or(&[]),
                kg,
                suite,
                provider,
            )?;

            RmcpWithState::new_state(Active::V2_0(res), true)
        } else if suite_policy.is_some() {
            return Err(ActivationError::RequiredRmcpPlusNotSupported);
        } else if authentication_caps.ipmi15_connections_supported {
            if rmcp_plus && ipmi.inner_mut().require_rmcp_plus() {
                return Err(ActivationError::RmcpPlusRequired);
            }
            let activated = ipmi.release().activate(
                &authentication_caps,
                privilege_level,
                username,
                password,
            )?;

            RmcpWithState::new_state(Active::V1_5(activated), true)
        } else {
            return Err(ActivationError::NoSupportedIpmiLANVersions);
        };

        if active.session_id().is_some() {
            active.reserve_teardown_sequence();
        }

        // Per IPMI v2.0 Revision 1.1 Sections 13.18 and 22.18, session setup only
        // establishes the maximum privilege ceiling; operating above User privilege
        // requires an explicit Set Session Privilege Level (App 0x3B) command.
        if u8::from(privilege_level) <= u8::from(PrivilegeLevel::User) {
            active.set_active_privilege(Some(privilege_level));
            return Ok(active);
        }

        let requested = RequestedPrivilegeLevel::try_from(privilege_level)
            .expect("privilege levels above User are never Callback");
        let previous_deadline = active.state_mut().socket_mut().limit_deadline(deadline);
        let elevation =
            crate::Ipmi::new(&mut active).send_recv(SetSessionPrivilegeLevel::new(requested));
        active
            .state_mut()
            .socket_mut()
            .restore_deadline(previous_deadline);

        match elevation {
            Ok(echoed) if echoed == privilege_level => {
                active.set_active_privilege(Some(echoed));
                Ok(active)
            }
            Ok(echoed) => {
                active.close_bounded_best_effort(CLEANUP_WAIT);
                Err(ActivationError::SessionPrivilegeLevelMismatch {
                    requested: privilege_level,
                    active: echoed,
                })
            }
            Err(err) => {
                active.close_bounded_best_effort(CLEANUP_WAIT);
                Err(ActivationError::SetSessionPrivilegeLevel(err))
            }
        }
    }
}

impl IpmiConnection for RmcpWithState<Active> {
    type SendError = RmcpIpmiError;

    type RecvError = RmcpIpmiReceiveError;

    type Error = RmcpIpmiError;

    fn send(&mut self, request: &mut crate::connection::Request) -> Result<(), Self::SendError> {
        let resets_bmc = self.targets_bmc_reset(request);
        let closes_self = self.targets_own_close_session(request);
        let result = match self.state_mut() {
            Active::V1_5(state) => state
                .send(request)
                .map_err(RmcpIpmiSendError::into_operation_error),
            Active::V2_0(state) => state.send(request),
        };
        match &result {
            Ok(()) => {
                if resets_bmc && self.healthy {
                    self.healthy = false;
                    self.pending_bmc_reset = true;
                    self.pending_self_close = None;
                } else if closes_self {
                    let was_healthy = self.healthy;
                    self.healthy = false;
                    self.pending_bmc_reset = false;
                    self.pending_self_close = Some(was_healthy);
                } else {
                    self.pending_bmc_reset = false;
                    self.pending_self_close = None;
                }
            }
            Err(RmcpIpmiError::SendOutcomeUnknown(_)) if resets_bmc => {
                self.mark_unhealthy();
            }
            Err(RmcpIpmiError::SendOutcomeUnknown(_)) if closes_self => {
                self.mark_unhealthy();
                self.session_closed = true;
            }
            Err(_) => {}
        }
        result
    }

    fn recv(&mut self) -> Result<Response, Self::RecvError> {
        let result = match self.state_mut() {
            Active::V1_5(state) => state.recv(),
            Active::V2_0(state) => state.recv(),
        };
        if !matches!(result, Err(RmcpIpmiReceiveError::NoPendingRequest)) {
            let pending_bmc_reset = core::mem::replace(&mut self.pending_bmc_reset, false);
            if pending_bmc_reset && matches!(&result, Ok(response) if response.cc() != 0) {
                self.healthy = true;
            }
            if let Some(was_healthy) = self.pending_self_close.take() {
                if matches!(&result, Ok(response) if response.cc() != 0) {
                    if was_healthy {
                        self.healthy = true;
                    }
                } else {
                    self.mark_unhealthy();
                    self.session_closed = true;
                }
            }
        }
        result
    }

    fn send_recv(
        &mut self,
        request: &mut crate::connection::Request,
    ) -> Result<Response, Self::Error> {
        let resets_bmc = self.targets_bmc_reset(request);
        let closes_self = self.targets_own_close_session(request);
        let result = match self.state_mut() {
            Active::V1_5(state) => state.send_recv(request),
            Active::V2_0(state) => state.send_recv(request),
        };
        let completed_or_ambiguous = matches!(&result, Ok(response) if response.cc() == 0)
            || matches!(
                &result,
                Err(RmcpIpmiError::SendOutcomeUnknown(_)
                    | RmcpIpmiError::OutcomeUnknown(_)
                    | RmcpIpmiError::Receive(_))
            );
        if resets_bmc && completed_or_ambiguous {
            self.mark_unhealthy();
        }
        if closes_self && completed_or_ambiguous {
            self.mark_unhealthy();
            self.session_closed = true;
        }
        result
    }
}

pub fn validate_ipmb_checksums(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }

    let first_checksum = Checksum::from_iter([data[0], data[1]]);

    if first_checksum != data[2] {
        return false;
    }

    let second_checksum = Checksum::from_iter(data[3..data.len() - 1].iter().copied());

    second_checksum == data[data.len() - 1]
}

pub(super) fn record_unrelated(
    error: RmcpIpmiReceiveError,
    first_mismatch: &mut Option<RmcpIpmiReceiveError>,
    unrelated: &mut usize,
) -> Result<(), RmcpIpmiReceiveError> {
    if first_mismatch.is_none() {
        *first_mismatch = Some(error);
    }
    count_unrelated(unrelated)
}

const APP_NETFN: u8 = 6;
const SEND_MESSAGE: u8 = 0x34;
const GET_MESSAGE: u8 = 0x33;
const GET_MESSAGE_FLAGS: u8 = 0x31;
const TRACK_REQUEST: u8 = 0x40;

fn ipmb_request(expected: ExpectedReply, data: &[u8]) -> Vec<u8> {
    let first = [
        expected.responder_addr,
        ((expected.netfn - 1) << 2) | expected.responder_lun.value(),
    ];
    let second = [
        expected.requestor_addr,
        (expected.sequence << 2) | expected.requestor_lun.value(),
        expected.cmd,
    ];
    let mut result = Vec::with_capacity(7 + data.len());
    result.extend_from_slice(&first);
    result.push(Checksum::from_iter(first));
    result.extend_from_slice(&second);
    result.extend_from_slice(data);
    result.push(Checksum::from_iter(
        second.into_iter().chain(data.iter().copied()),
    ));
    result
}

fn valid_hop(hop: IpmbTarget) -> bool {
    hop.address.0 >= 2
        && hop.address.0 & 1 == 0
        && matches!(hop.channel, Channel::Primary | Channel::Numbered(_))
}

fn correlate(data: &[u8], expected: ExpectedReply) -> Result<Response, RmcpIpmiReceiveError> {
    if data.len() < 8 {
        return Err(RmcpIpmiReceiveError::NotEnoughData);
    }
    if !validate_ipmb_checksums(data) {
        return Err(RmcpIpmiReceiveError::IpmbChecksumFailed);
    }
    if data[0] != expected.requestor_addr
        || data[1] & 3 != expected.requestor_lun.value()
        || data[3] != expected.responder_addr
        || data[4] & 3 != expected.responder_lun.value()
        || data[4] >> 2 != expected.sequence
        || data[1] >> 2 != expected.netfn
        || data[5] != expected.cmd
    {
        return Err(RmcpIpmiReceiveError::IpmbResponseMismatch);
    }
    Response::new(
        crate::connection::Message::new_raw(
            data[1] >> 2,
            data[5],
            data[6..data.len() - 1].to_vec(),
        ),
        i64::from(expected.sequence),
    )
    .ok_or(RmcpIpmiReceiveError::EmptyMessage)
}

impl IpmbState {
    fn unretired_sequences(&self) -> usize {
        (0..64)
            .take_while(|index| {
                !self.retired_sequences[(self.ipmb_sequence as usize + index) & 0x3f]
            })
            .count()
    }

    pub fn remaining_sequences(&self) -> usize {
        self.unretired_sequences()
            .saturating_sub(usize::from(self.teardown_reserved))
    }

    pub(super) fn reserve_teardown_sequence(&mut self) {
        self.teardown_reserved = true;
    }

    pub(super) fn prepare_for_teardown(&mut self) {
        self.teardown_reserved = false;
        self.pending = None;
        self.reserved_sequences = None;
    }

    pub fn reserve_sequences(&mut self, minimum: usize) -> bool {
        if self.pending.is_some()
            || self.reserved_sequences.is_some()
            || self.remaining_sequences() < minimum
        {
            return false;
        }
        self.reserved_sequences = Some(minimum);
        true
    }

    pub fn release_sequences(&mut self) {
        self.reserved_sequences = None;
    }

    pub fn retire_pending(&mut self) {
        self.pending = None;
    }

    fn next_reply(
        &mut self,
        netfn: u8,
        cmd: u8,
        responder_addr: u8,
        responder_lun: LogicalUnit,
        requestor_addr: u8,
    ) -> ExpectedReply {
        let sequence = self.ipmb_sequence & 0x3f;
        self.ipmb_sequence = (sequence + 1) & 0x3f;
        self.retired_sequences[sequence as usize] = true;
        ExpectedReply {
            sequence,
            netfn: netfn + 1,
            cmd,
            responder_addr,
            responder_lun,
            requestor_addr,
            requestor_lun: self.requestor_lun,
        }
    }

    pub fn begin(
        &mut self,
        request: &Request,
        deadline: Instant,
    ) -> Result<Vec<u8>, RmcpIpmiSendError> {
        if self.pending.is_some() {
            return Err(RmcpIpmiSendError::RequestPending);
        }
        let (target, transit) = match request.target() {
            RequestTargetAddress::Bmc(lun) => (None, Some(lun)),
            RequestTargetAddress::BmcOrIpmb(Address(addr), channel, lun)
                if addr == self.responder_addr
                    && matches!(channel, Channel::Current | Channel::Primary) =>
            {
                (None, Some(lun))
            }
            RequestTargetAddress::BmcOrIpmb(address, channel, lun) => {
                (Some((IpmbTarget::new(address, channel, lun), None)), None)
            }
            RequestTargetAddress::Bridged { target, transit } => (Some((target, transit)), None),
        };
        if request.netfn().request_value() > 0x3e {
            return Err(RmcpIpmiSendError::InvalidNetfn(request.netfn_raw()));
        }
        if let Some((target, transit)) = target {
            if !valid_hop(target)
                || transit.is_some_and(|hop| {
                    !valid_hop(hop)
                        || hop.address == target.address && hop.channel == target.channel
                        || hop.address.0 == self.responder_addr
                })
            {
                return Err(RmcpIpmiSendError::InvalidBridgeTarget);
            }
            let len = 7 + request.data().len() + 8 * (1 + usize::from(transit.is_some()));
            if len > u8::MAX as usize {
                return Err(RmcpIpmiSendError::BridgePayloadTooLarge(len));
            }
        }
        let needed = if let Some((_, transit)) = target {
            2 + usize::from(transit.is_some())
        } else {
            1
        };
        if self
            .reserved_sequences
            .is_some_and(|minimum| minimum < needed)
        {
            return Err(RmcpIpmiSendError::IpmbSequenceExhausted);
        }
        if self.remaining_sequences() < needed {
            return Err(RmcpIpmiSendError::IpmbSequenceExhausted);
        }
        if (0..needed).any(|i| self.retired_sequences[(self.ipmb_sequence as usize + i) & 0x3f]) {
            return Err(RmcpIpmiSendError::IpmbSequenceExhausted);
        }
        if let Some(minimum) = &mut self.reserved_sequences {
            *minimum -= needed;
        }
        let (payload, final_reply, send_acks, queue_channel) = if let Some((target, transit)) =
            target
        {
            let bmc_ack = self.next_reply(
                APP_NETFN,
                SEND_MESSAGE,
                self.responder_addr,
                LogicalUnit::Zero,
                self.requestor_addr,
            );
            let transit_ack = transit.map(|hop| {
                self.next_reply(
                    APP_NETFN,
                    SEND_MESSAGE,
                    hop.address.0,
                    hop.lun,
                    self.requestor_addr,
                )
            });
            let final_reply = self.next_reply(
                request.netfn().request_value(),
                request.cmd(),
                target.address.0,
                target.lun,
                if transit.is_some() {
                    self.responder_addr
                } else {
                    self.requestor_addr
                },
            );
            let mut inner = ipmb_request(final_reply, request.data());
            if let Some(ack) = transit_ack {
                let mut body = Vec::with_capacity(1 + inner.len());
                body.push(TRACK_REQUEST | target.channel.value());
                body.extend_from_slice(&inner);
                inner = ipmb_request(ack, &body);
            }
            let mut body = Vec::with_capacity(1 + inner.len());
            body.push(
                TRACK_REQUEST | transit.map_or(target.channel.value(), |hop| hop.channel.value()),
            );
            body.extend_from_slice(&inner);
            (
                ipmb_request(bmc_ack, &body),
                final_reply,
                [Some(bmc_ack), transit_ack],
                transit.map_or(target.channel.value(), |hop| hop.channel.value()),
            )
        } else {
            let reply = self.next_reply(
                request.netfn().request_value(),
                request.cmd(),
                self.responder_addr,
                transit.expect("local LUN"),
                self.requestor_addr,
            );
            (ipmb_request(reply, request.data()), reply, [None, None], 0)
        };
        self.pending = Some(PendingRequest {
            final_reply,
            send_acks,
            acked: [false; 2],
            poll: None,
            deferred: None,
            queue_channel,
            queue_available: false,
            deadline,
            poll_blocked: false,
        });
        Ok(payload)
    }

    pub fn needs_poll(&self) -> bool {
        self.pending.as_ref().is_some_and(|p| {
            self.get_message_supported
                && !p.poll_blocked
                && p.send_acks[0].is_some()
                && p.acked[0]
                && p.poll.is_none()
        })
    }

    pub fn queue_available(&self) -> bool {
        self.pending.as_ref().is_some_and(|p| p.queue_available)
    }

    pub fn stop_polling(&mut self) {
        self.get_message_supported = false;
    }

    pub fn poll_message(&mut self) -> Result<Vec<u8>, RmcpIpmiSendError> {
        if !self.needs_poll() {
            return Err(RmcpIpmiSendError::RequestPending);
        }
        let seq = self.ipmb_sequence as usize;
        if self.remaining_sequences() == 0 || self.retired_sequences[seq] {
            return Err(RmcpIpmiSendError::IpmbSequenceExhausted);
        }
        if self
            .reserved_sequences
            .is_some_and(|minimum| self.remaining_sequences() <= minimum)
        {
            self.pending.as_mut().expect("needs_poll").poll_blocked = true;
            return Err(RmcpIpmiSendError::IpmbSequenceReserved);
        }
        let reply = self.next_reply(
            APP_NETFN,
            if self.queue_available() {
                GET_MESSAGE
            } else {
                GET_MESSAGE_FLAGS
            },
            self.responder_addr,
            LogicalUnit::Zero,
            self.requestor_addr,
        );
        self.pending.as_mut().expect("needs_poll").poll = Some(reply);
        Ok(ipmb_request(reply, &[]))
    }

    pub fn receive(&mut self, data: &[u8]) -> Result<Option<Response>, RmcpIpmiReceiveError> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(RmcpIpmiReceiveError::NoPendingRequest)?;
        let response = Self::receive_nested(pending, data, 0, &mut self.get_message_supported)?;
        if response.is_some() {
            self.pending = None;
        }
        Ok(response)
    }

    fn receive_nested(
        pending: &mut PendingRequest,
        data: &[u8],
        depth: u8,
        get_message_supported: &mut bool,
    ) -> Result<Option<Response>, RmcpIpmiReceiveError> {
        if depth > 2 {
            return Err(RmcpIpmiReceiveError::IpmbResponseMismatch);
        }
        if let Some(poll) = pending.poll {
            if correlate(data, poll).is_ok() {
                let response = correlate(data, poll)?;
                pending.poll = None;
                match response.cc() {
                    0 => {}
                    0x80 if poll.cmd == GET_MESSAGE => {
                        pending.queue_available = false;
                        return Ok(None);
                    }
                    0xc1 | 0xc2 | 0xd6 => {
                        *get_message_supported = false;
                        return Ok(None);
                    }
                    // Retry only read-only queue probes, never the original command.
                    0xc0 | 0xc3 | 0xce | 0xd0..=0xd2 | 0xd5 => {
                        pending.queue_available = false;
                        return Ok(None);
                    }
                    code => {
                        return Err(RmcpIpmiReceiveError::BridgeQueueCompletion {
                            command: poll.cmd,
                            code,
                        });
                    }
                }
                if poll.cmd == GET_MESSAGE_FLAGS {
                    if response.data().len() != 1 {
                        return Err(RmcpIpmiReceiveError::NotEnoughData);
                    }
                    pending.queue_available = response.data()[0] & 1 != 0;
                    return Ok(None);
                }
                pending.queue_available = false;
                let body = response.data();
                if body.len() < 8 {
                    return Err(RmcpIpmiReceiveError::NotEnoughData);
                }
                if body[0] != pending.queue_channel {
                    return Err(RmcpIpmiReceiveError::IpmbResponseMismatch);
                }
                let queued = &body[1..];
                // Get Message on some BMCs omits the destination address
                // (the first IPMB byte). Its checksum still covers that byte.
                let packet = if validate_ipmb_checksums(queued) {
                    queued.to_vec()
                } else {
                    let mut full = Vec::with_capacity(queued.len() + 1);
                    full.push(0u8.wrapping_sub(queued[0].wrapping_add(queued[1])));
                    full.extend_from_slice(queued);
                    if !validate_ipmb_checksums(&full) {
                        return Err(RmcpIpmiReceiveError::IpmbChecksumFailed);
                    }
                    full
                };
                return Self::receive_nested(pending, &packet, depth + 1, get_message_supported);
            }
        }
        for hop in 0..2 {
            if let Some(expected) = pending.send_acks[hop] {
                if correlate(data, expected).is_ok() {
                    if pending.acked[hop] {
                        return Err(RmcpIpmiReceiveError::IpmbResponseMismatch);
                    }
                    let response = correlate(data, expected)?;
                    if response.cc() != 0 {
                        return Err(RmcpIpmiReceiveError::BridgeCompletion {
                            hop: hop as u8,
                            code: response.cc(),
                        });
                    }
                    pending.acked[hop] = true;
                    if !response.data().is_empty() {
                        return Self::receive_nested(
                            pending,
                            response.data(),
                            depth + 1,
                            get_message_supported,
                        );
                    }
                    if pending.acked[0] && (pending.send_acks[1].is_none() || pending.acked[1]) {
                        return Ok(pending.deferred.take());
                    }
                    return Ok(None);
                }
            }
        }
        let response = correlate(data, pending.final_reply)?;
        if (pending.acked[0] || pending.send_acks[0].is_none())
            && (pending.send_acks[1].is_none() || pending.acked[1])
        {
            return Ok(Some(response));
        }
        if pending.deferred.is_some() {
            return Err(RmcpIpmiReceiveError::IpmbResponseMismatch);
        }
        pending.deferred = Some(response);
        Ok(None)
    }
}

#[test]
fn ipmb_message_test() {
    use crate::connection::Message;

    let data = IpmbState::default()
        .begin(
            &crate::connection::Request::new(
                Message::new_raw(0x0D, 0x0B, vec![0x01, 0x02, 0x03]),
                crate::connection::RequestTargetAddress::Bmc(crate::connection::LogicalUnit::One),
            ),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();

    let expected = vec![0x20, 0x31, 0xAF, 0x81, 0x00, 0x0B, 0x01, 0x02, 0x03, 0x6E];

    assert_eq!(expected, data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::{Address, Message, NetFn};

    fn hop(address: u8, channel: u8, lun: LogicalUnit) -> IpmbTarget {
        IpmbTarget::new(Address(address), Channel::new(channel).unwrap(), lun)
    }

    fn bridge(transit: Option<IpmbTarget>) -> Request {
        Request::new(
            Message::new_request(NetFn::Chassis, 2, vec![0x01]),
            RequestTargetAddress::Bridged {
                target: hop(0x52, 2, LogicalUnit::Three),
                transit,
            },
        )
    }

    fn answer(expected: ExpectedReply, cc: u8, body: &[u8]) -> Vec<u8> {
        let first = [
            expected.requestor_addr,
            (expected.netfn << 2) | expected.requestor_lun.value(),
        ];
        let second = [
            expected.responder_addr,
            (expected.sequence << 2) | expected.responder_lun.value(),
            expected.cmd,
            cc,
        ];
        let mut result = vec![first[0], first[1], Checksum::from_iter(first)];
        result.extend_from_slice(&second);
        result.extend_from_slice(body);
        result.push(Checksum::from_iter(
            second.into_iter().chain(body.iter().copied()),
        ));
        result
    }

    fn poll_available(state: &mut IpmbState) -> ExpectedReply {
        let flags = state.poll_message().unwrap();
        assert_eq!(flags[5], GET_MESSAGE_FLAGS);
        let expected = state.pending.as_ref().unwrap().poll.unwrap();
        assert!(state.receive(&answer(expected, 0, &[1])).unwrap().is_none());
        assert!(state.queue_available());
        let get = state.poll_message().unwrap();
        assert_eq!(get[5], GET_MESSAGE);
        state.pending.as_ref().unwrap().poll.unwrap()
    }

    fn request() -> Request {
        Request::new(
            Message::new_request(NetFn::Chassis, 2, vec![0x01]),
            RequestTargetAddress::Bmc(LogicalUnit::One),
        )
    }

    fn reply(sequence: u8) -> Vec<u8> {
        let mut data = vec![0x81, 0x04, 0, 0x20, (sequence << 2) | 1, 2, 0];
        data[2] = Checksum::from_iter(data[..2].iter().copied());
        data.push(Checksum::from_iter(data[3..].iter().copied()));
        data
    }

    #[test]
    fn reserved_bridge_sequences_survive_polls_and_never_wrap_or_reuse() {
        let mut state = IpmbState::default();
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(state.reserve_sequences(64));
        assert!(!state.reserve_sequences(1));
        let bridged_request = bridge(None);
        state.begin(&bridged_request, deadline).unwrap();
        assert_eq!(state.remaining_sequences(), 62);
        let pending = state.pending.as_ref().unwrap();
        let ack = pending.send_acks[0].unwrap();
        let final_reply = pending.final_reply;
        assert!(state.receive(&answer(ack, 0, &[])).unwrap().is_none());
        assert!(matches!(
            state.poll_message(),
            Err(RmcpIpmiSendError::IpmbSequenceReserved)
        ));
        assert_eq!(state.remaining_sequences(), 62);
        assert!(!state.needs_poll());
        assert!(state
            .receive(&answer(final_reply, 0, &[]))
            .unwrap()
            .is_some());
        state.release_sequences();
        for _ in 0..62 {
            state.begin(&request(), deadline).unwrap();
            state.retire_pending();
        }
        assert_eq!(state.remaining_sequences(), 0);
        assert!(matches!(
            state.begin(&request(), deadline),
            Err(RmcpIpmiSendError::IpmbSequenceExhausted)
        ));
    }

    #[test]
    fn response_correlation_and_both_checksums() {
        let mut state = IpmbState::default();
        let deadline = Instant::now() + Duration::from_secs(1);
        let req = request();
        state.begin(&req, deadline).unwrap();
        assert!(matches!(
            state.begin(&req, deadline),
            Err(RmcpIpmiSendError::RequestPending)
        ));
        assert_eq!(state.receive(&reply(0)).unwrap().unwrap().seq(), 0);
        for (index, value) in [(0, 0x82), (1, 0x08), (3, 0x21), (4, 0x05), (5, 0x03)] {
            state.begin(&req, deadline).unwrap();
            let mut bad = reply((state.ipmb_sequence.wrapping_sub(1)) & 0x3f);
            bad[index] = value;
            bad[2] = Checksum::from_iter(bad[..2].iter().copied());
            let last = bad.len() - 1;
            bad[last] = Checksum::from_iter(bad[3..last].iter().copied());
            assert!(
                matches!(
                    state.receive(&bad),
                    Err(RmcpIpmiReceiveError::IpmbResponseMismatch)
                ),
                "index {index}"
            );
            state.retire_pending();
        }
        for index in [2, 7] {
            state.begin(&req, deadline).unwrap();
            let mut bad = reply((state.ipmb_sequence.wrapping_sub(1)) & 0x3f);
            bad[index] ^= 1;
            assert!(matches!(
                state.receive(&bad),
                Err(RmcpIpmiReceiveError::IpmbChecksumFailed)
            ));
            state.retire_pending();
        }
        state.begin(&req, deadline).unwrap();
        let short = &reply((state.ipmb_sequence.wrapping_sub(1)) & 0x3f)[..7];
        assert!(matches!(
            state.receive(short),
            Err(RmcpIpmiReceiveError::NotEnoughData)
        ));
        state.retire_pending();
        let failed_sequence = (state.ipmb_sequence - 1) & 0x3f;
        state.ipmb_sequence = failed_sequence;
        assert!(matches!(
            state.begin(&req, deadline),
            Err(RmcpIpmiSendError::IpmbSequenceExhausted)
        ));
        state.ipmb_sequence = 63;
        let data = state.begin(&req, deadline).unwrap();
        assert_eq!(data[4] >> 2, 63);
        assert_eq!(state.receive(&reply(63)).unwrap().unwrap().seq(), 63);
        assert_eq!(state.ipmb_sequence, 0);
    }

    #[test]
    fn bridged_target_is_not_silently_addressed_as_bmc() {
        let mut state = IpmbState::default();
        let bridged = Request::new(
            Message::new_request(NetFn::Chassis, 2, vec![]),
            RequestTargetAddress::BmcOrIpmb(Address(0x22), Channel::Primary, LogicalUnit::Zero),
        );
        let wire = state.begin(&bridged, Instant::now()).unwrap();
        assert_eq!((wire[0], wire[1], wire[5]), (0x20, 0x18, 0x34));
        assert_eq!(wire[6], 0x40);
        assert_eq!((wire[7], wire[8]), (0x22, 0x00));
        state.retire_pending();
        let local = Request::new(
            Message::new_request(NetFn::Chassis, 2, vec![]),
            RequestTargetAddress::BmcOrIpmb(Address(0x20), Channel::Current, LogicalUnit::Zero),
        );
        assert!(state.begin(&local, Instant::now()).is_ok());
    }

    #[test]
    fn single_hop_wire_and_tracked_get_message() {
        let mut state = IpmbState::default();
        let wire = state.begin(&bridge(None), Instant::now()).unwrap();
        assert!(validate_ipmb_checksums(&wire));
        assert_eq!(&wire[..7], &[0x20, 0x18, 0xc8, 0x81, 0, 0x34, 0x42]);
        assert_eq!(
            (wire[7], wire[8], wire[10], wire[11], wire[12], wire[13]),
            (0x52, 0x03, 0x81, 0x04, 2, 1)
        );
        assert!(validate_ipmb_checksums(&wire[7..wire.len() - 1]));
        let pending = state.pending.as_ref().unwrap();
        let ack = answer(pending.send_acks[0].unwrap(), 0, &[]);
        let final_reply = answer(pending.final_reply, 0, &[0xab]);
        assert!(state.receive(&ack).unwrap().is_none());
        assert!(state.needs_poll());
        let poll = poll_available(&mut state);
        assert_eq!(poll.sequence, 3);
        assert!(state.receive(&answer(poll, 0x80, &[])).unwrap().is_none());
        assert!(state.needs_poll());
        assert!(!state.queue_available());
        let poll = poll_available(&mut state);
        let mut wrong = final_reply.clone();
        wrong[4] ^= 4;
        let last = wrong.len() - 1;
        wrong[last] = Checksum::from_iter(wrong[3..last].iter().copied());
        assert!(matches!(
            state.receive(&wrong),
            Err(RmcpIpmiReceiveError::IpmbResponseMismatch)
        ));
        let mut body = vec![2];
        body.extend_from_slice(&final_reply[1..]);
        let response = state.receive(&answer(poll, 0, &body)).unwrap().unwrap();
        assert_eq!(
            (response.seq(), response.cc(), response.data()),
            (1, 0, &[0xab][..])
        );
        assert!(matches!(
            state.receive(&final_reply),
            Err(RmcpIpmiReceiveError::NoPendingRequest)
        ));
    }

    #[test]
    fn get_message_full_ipmb_and_corrupted_queued_checksum() {
        let mut state = IpmbState::default();
        state.begin(&bridge(None), Instant::now()).unwrap();
        let p = state.pending.as_ref().unwrap();
        let ack = answer(p.send_acks[0].unwrap(), 0, &[]);
        let final_reply = answer(p.final_reply, 0, &[]);
        state.receive(&ack).unwrap();
        let poll = poll_available(&mut state);
        let mut bad = final_reply.clone();
        let checksum = bad.len() - 1;
        bad[checksum] ^= 1;
        let mut body = vec![2];
        body.extend_from_slice(&bad[1..]);
        assert!(matches!(
            state.receive(&answer(poll, 0, &body)),
            Err(RmcpIpmiReceiveError::IpmbChecksumFailed)
        ));
        state.retire_pending();

        state.begin(&bridge(None), Instant::now()).unwrap();
        let p = state.pending.as_ref().unwrap();
        let ack = answer(p.send_acks[0].unwrap(), 0, &[]);
        let final_reply = answer(p.final_reply, 0, &[]);
        state.receive(&ack).unwrap();
        let poll = poll_available(&mut state);
        let mut body = vec![2];
        body.extend_from_slice(&final_reply);
        assert!(state.receive(&answer(poll, 0, &body)).unwrap().is_some());
    }

    #[test]
    fn unsupported_queue_commands_switch_to_pushed_replies_for_the_session() {
        for unsupported in [GET_MESSAGE_FLAGS, GET_MESSAGE] {
            let mut state = IpmbState::default();
            state.begin(&bridge(None), Instant::now()).unwrap();
            let pending = state.pending.as_ref().unwrap();
            let ack = answer(pending.send_acks[0].unwrap(), 0, &[]);
            let target = answer(pending.final_reply, 0, &[0xa5]);
            state.receive(&ack).unwrap();
            let poll = if unsupported == GET_MESSAGE_FLAGS {
                state.poll_message().unwrap();
                state.pending.as_ref().unwrap().poll.unwrap()
            } else {
                poll_available(&mut state)
            };
            assert_eq!(poll.cmd, unsupported);
            assert!(state.receive(&answer(poll, 0xc1, &[])).unwrap().is_none());
            assert!(state.pending.is_some());
            assert!(!state.needs_poll());
            assert_eq!(state.receive(&target).unwrap().unwrap().data(), &[0xa5]);

            state.begin(&bridge(None), Instant::now()).unwrap();
            let ack = state.pending.as_ref().unwrap().send_acks[0].unwrap();
            state.receive(&answer(ack, 0, &[])).unwrap();
            assert!(!state.needs_poll());
            state.retire_pending();
        }
    }

    #[test]
    fn transient_queue_busy_rechecks_flags_without_resending_target() {
        for busy_command in [GET_MESSAGE_FLAGS, GET_MESSAGE] {
            let mut state = IpmbState::default();
            state.begin(&bridge(None), Instant::now()).unwrap();
            let p = state.pending.as_ref().unwrap();
            let ack = answer(p.send_acks[0].unwrap(), 0, &[]);
            let final_reply = answer(p.final_reply, 0, &[0x55]);
            state.receive(&ack).unwrap();
            let busy = if busy_command == GET_MESSAGE_FLAGS {
                state.poll_message().unwrap();
                state.pending.as_ref().unwrap().poll.unwrap()
            } else {
                poll_available(&mut state)
            };
            assert_eq!(busy.cmd, busy_command);
            assert!(state.receive(&answer(busy, 0xc0, &[])).unwrap().is_none());
            assert!(state.needs_poll());
            assert!(!state.queue_available());
            let poll = poll_available(&mut state);
            assert_ne!(busy.sequence, poll.sequence);
            let mut body = vec![2];
            body.extend_from_slice(&final_reply[1..]);
            assert_eq!(
                state
                    .receive(&answer(poll, 0, &body))
                    .unwrap()
                    .unwrap()
                    .data(),
                &[0x55]
            );
            assert!(state.get_message_supported);
        }
    }

    #[test]
    fn dual_hop_nested_and_out_of_order_replies() {
        let transit = hop(0x30, 1, LogicalUnit::One);
        let mut state = IpmbState::default();
        let wire = state.begin(&bridge(Some(transit)), Instant::now()).unwrap();
        assert!(validate_ipmb_checksums(&wire));
        assert_eq!(
            (wire[6], wire[7], wire[8], wire[10], wire[11], wire[12], wire[13]),
            (0x41, 0x30, 0x19, 0x81, 0x04, 0x34, 0x42)
        );
        assert_eq!(
            (wire[14], wire[15], wire[17], wire[18]),
            (0x52, 0x03, 0x20, 0x08)
        );
        assert!(validate_ipmb_checksums(&wire[7..wire.len() - 1]));
        assert!(validate_ipmb_checksums(&wire[14..wire.len() - 2]));
        let p = state.pending.as_ref().unwrap();
        let final_reply = answer(p.final_reply, 0, &[0xdd]);
        let transit_ack = answer(p.send_acks[1].unwrap(), 0, &final_reply);
        let outer_ack = answer(p.send_acks[0].unwrap(), 0, &transit_ack);
        assert_eq!(state.receive(&outer_ack).unwrap().unwrap().data(), &[0xdd]);

        state.begin(&bridge(Some(transit)), Instant::now()).unwrap();
        let p = state.pending.as_ref().unwrap();
        let final_reply = answer(p.final_reply, 0, &[]);
        let transit_ack = answer(p.send_acks[1].unwrap(), 0, &[]);
        let outer_ack = answer(p.send_acks[0].unwrap(), 0, &[]);
        assert!(state.receive(&final_reply).unwrap().is_none());
        assert!(state.receive(&transit_ack).unwrap().is_none());
        assert!(!state.needs_poll());
        assert!(state.receive(&outer_ack).unwrap().is_some());
        assert!(state.pending.is_none());
    }

    #[test]
    fn dual_hop_queued_replies_and_correlation_failures() {
        let mut state = IpmbState::default();
        state
            .begin(
                &bridge(Some(hop(0x30, 1, LogicalUnit::One))),
                Instant::now(),
            )
            .unwrap();
        let p = state.pending.as_ref().unwrap();
        let outer = answer(p.send_acks[0].unwrap(), 0, &[]);
        let transit = answer(p.send_acks[1].unwrap(), 0, &[]);
        let final_reply = answer(p.final_reply, 0, &[]);
        let mut corrupted = outer.clone();
        corrupted[2] ^= 1;
        assert!(matches!(
            state.receive(&corrupted),
            Err(RmcpIpmiReceiveError::IpmbChecksumFailed)
        ));
        let mut wrong_lun = transit.clone();
        wrong_lun[4] ^= 1;
        let last = wrong_lun.len() - 1;
        wrong_lun[last] = Checksum::from_iter(wrong_lun[3..last].iter().copied());
        assert!(matches!(
            state.receive(&wrong_lun),
            Err(RmcpIpmiReceiveError::IpmbResponseMismatch)
        ));
        assert!(state.receive(&outer).unwrap().is_none());
        let poll = poll_available(&mut state);
        let unrelated = answer(
            ExpectedReply {
                responder_addr: 0x54,
                ..state.pending.as_ref().unwrap().final_reply
            },
            0,
            &[],
        );
        let mut body = vec![1];
        body.extend_from_slice(&unrelated[1..]);
        assert!(matches!(
            state.receive(&answer(poll, 0, &body)),
            Err(RmcpIpmiReceiveError::IpmbResponseMismatch)
        ));
        let poll = poll_available(&mut state);
        let mut body = vec![2]; // target channel is 2; BMC receive queue is on transit channel 1
        body.extend_from_slice(&transit[1..]);
        assert!(matches!(
            state.receive(&answer(poll, 0, &body)),
            Err(RmcpIpmiReceiveError::IpmbResponseMismatch)
        ));
        body[0] = 1;
        let poll = poll_available(&mut state);
        assert!(state.receive(&answer(poll, 0, &body)).unwrap().is_none());
        assert!(matches!(
            state.receive(&transit),
            Err(RmcpIpmiReceiveError::IpmbResponseMismatch)
        ));
        let poll = poll_available(&mut state);
        body.truncate(1);
        body.extend_from_slice(&final_reply[1..]);
        assert!(state.receive(&answer(poll, 0, &body)).unwrap().is_some());
    }

    #[test]
    fn bridge_errors_fail_closed_without_resending() {
        let mut state = IpmbState::default();
        let req = bridge(None);
        let wire = state.begin(&req, Instant::now()).unwrap();
        assert!(matches!(
            state.begin(&req, Instant::now()),
            Err(RmcpIpmiSendError::RequestPending)
        ));
        let p = state.pending.as_ref().unwrap();
        assert!(matches!(
            state.receive(&answer(p.send_acks[0].unwrap(), 0xc1, &[])),
            Err(RmcpIpmiReceiveError::BridgeCompletion { hop: 0, code: 0xc1 })
        ));
        state.retire_pending();
        assert_eq!(wire[4] >> 2, 0);
        let invalid = Request::new(
            Message::new_request(NetFn::Chassis, 2, vec![]),
            RequestTargetAddress::Bridged {
                target: hop(0x53, 0, LogicalUnit::Zero),
                transit: None,
            },
        );
        assert!(matches!(
            state.begin(&invalid, Instant::now()),
            Err(RmcpIpmiSendError::InvalidBridgeTarget)
        ));
        let too_large = Request::new(
            Message::new_request(NetFn::Chassis, 2, vec![0; 241]),
            RequestTargetAddress::Bridged {
                target: hop(0x52, 0, LogicalUnit::Zero),
                transit: None,
            },
        );
        assert!(matches!(
            state.begin(&too_large, Instant::now()),
            Err(RmcpIpmiSendError::BridgePayloadTooLarge(_))
        ));
    }

    #[test]
    fn each_bridge_hop_rejects_wrong_address_lun_sequence_netfn_and_command() {
        for hop in 0..3 {
            for field in [0, 1, 3, 4, 5] {
                let mut state = IpmbState::default();
                state
                    .begin(
                        &bridge(Some(hop_target())),
                        Instant::now() + Duration::from_secs(1),
                    )
                    .unwrap();
                let p = state.pending.as_ref().unwrap();
                let expected = match hop {
                    0 => p.send_acks[0].unwrap(),
                    1 => p.send_acks[1].unwrap(),
                    _ => p.final_reply,
                };
                let mut bad = answer(expected, 0, &[]);
                bad[field] ^= if field == 4 { 4 } else { 1 };
                bad[2] = Checksum::from_iter(bad[..2].iter().copied());
                let last = bad.len() - 1;
                bad[last] = Checksum::from_iter(bad[3..last].iter().copied());
                assert!(
                    matches!(
                        state.receive(&bad),
                        Err(RmcpIpmiReceiveError::IpmbResponseMismatch)
                    ),
                    "hop {hop} field {field}"
                );
            }
        }
    }

    fn hop_target() -> IpmbTarget {
        hop(0x30, 1, LogicalUnit::One)
    }

    #[test]
    fn queued_bridge_error_and_sequence_budget_are_bounded() {
        let mut state = IpmbState::default();
        state.begin(&bridge(None), Instant::now()).unwrap();
        let ack = state.pending.as_ref().unwrap().send_acks[0].unwrap();
        state.receive(&answer(ack, 0, &[])).unwrap();
        let mut polls = 0;
        loop {
            match state.poll_message() {
                Ok(_) => {
                    polls += 1;
                    let reply = state.pending.as_ref().unwrap().poll.unwrap();
                    assert_eq!(reply.cmd, GET_MESSAGE_FLAGS);
                    assert!(state.receive(&answer(reply, 0, &[0])).unwrap().is_none());
                }
                Err(RmcpIpmiSendError::IpmbSequenceExhausted) => break,
                other => panic!("unexpected poll result: {other:?}"),
            }
        }
        assert_eq!(polls, 62);
        state.stop_polling();
        assert!(!state.needs_poll());
        let target = answer(state.pending.as_ref().unwrap().final_reply, 0, &[0xa5]);
        assert_eq!(state.receive(&target).unwrap().unwrap().data(), &[0xa5]);
        assert!(matches!(
            state.begin(&bridge(None), Instant::now()),
            Err(RmcpIpmiSendError::IpmbSequenceExhausted)
        ));

        let mut state = IpmbState::default();
        state
            .begin(&bridge(Some(hop_target())), Instant::now())
            .unwrap();
        let p = state.pending.as_ref().unwrap();
        let outer = answer(p.send_acks[0].unwrap(), 0, &[]);
        let transit_error = answer(p.send_acks[1].unwrap(), 0xc1, &[]);
        state.receive(&outer).unwrap();
        assert!(matches!(
            state.receive(&transit_error),
            Err(RmcpIpmiReceiveError::BridgeCompletion { hop: 1, code: 0xc1 })
        ));
        state.retire_pending();

        let mut state = IpmbState::default();
        state.begin(&bridge(None), Instant::now()).unwrap();
        let ack = state.pending.as_ref().unwrap().send_acks[0].unwrap();
        state.receive(&answer(ack, 0, &[])).unwrap();
        let poll = poll_available(&mut state);
        assert!(matches!(
            state.receive(&answer(poll, 0xcc, &[])),
            Err(RmcpIpmiReceiveError::BridgeQueueCompletion {
                command: GET_MESSAGE,
                code: 0xcc
            })
        ));
        state.retire_pending();
        state.begin(&bridge(None), Instant::now()).unwrap();
        let ack = state.pending.as_ref().unwrap().send_acks[0].unwrap();
        state.receive(&answer(ack, 0, &[])).unwrap();
        state.poll_message().unwrap();
        let flags = state.pending.as_ref().unwrap().poll.unwrap();
        assert!(matches!(
            state.receive(&answer(flags, 0xcc, &[])),
            Err(RmcpIpmiReceiveError::BridgeQueueCompletion {
                command: GET_MESSAGE_FLAGS,
                code: 0xcc
            })
        ));
    }

    #[test]
    fn teardown_reserved_sequence_survives_requests_and_bridge_polls_until_teardown() {
        let mut state = IpmbState::default();
        let deadline = Instant::now() + Duration::from_secs(1);
        state.reserve_teardown_sequence();
        assert_eq!(state.remaining_sequences(), 63);
        assert!(!state.reserve_sequences(64));
        assert!(state.reserve_sequences(63));
        state.release_sequences();

        for _ in 0..61 {
            state.begin(&request(), deadline).unwrap();
            state.retire_pending();
        }
        assert_eq!(state.remaining_sequences(), 2);

        state.begin(&bridge(None), deadline).unwrap();
        assert_eq!(state.remaining_sequences(), 0);
        let pending = state.pending.as_ref().unwrap();
        let ack = answer(pending.send_acks[0].unwrap(), 0, &[]);
        let final_reply = answer(pending.final_reply, 0, &[0x42]);
        assert!(state.receive(&ack).unwrap().is_none());
        assert!(state.needs_poll());
        assert!(matches!(
            state.poll_message(),
            Err(RmcpIpmiSendError::IpmbSequenceExhausted)
        ));
        assert_eq!(
            state.receive(&final_reply).unwrap().unwrap().data(),
            &[0x42]
        );
        assert_eq!(state.remaining_sequences(), 0);
        assert!(matches!(
            state.begin(&request(), deadline),
            Err(RmcpIpmiSendError::IpmbSequenceExhausted)
        ));

        state.prepare_for_teardown();
        assert_eq!(state.remaining_sequences(), 1);
        let teardown_wire = state.begin(&request(), deadline).unwrap();
        assert_eq!(teardown_wire[4] >> 2, 63);
    }
}
