# `k` Branch Changelog (`cataggar/ipmi-rs`)

This file tracks changes in the `k` branch of the [`cataggar/ipmi-rs`](https://github.com/cataggar/ipmi-rs) fork on top of upstream [`datdenkikniet/ipmi-rs`](https://github.com/datdenkikniet/ipmi-rs). Upstream release notes remain in [`CHANGELOG.md`](./CHANGELOG.md).

## Tagging Instructions

Releases on the `k` branch are tagged using the scheme:

```text
v{version}-k.{counter}
```

* `{version}` is the `package.version` value in `ipmi-rs\Cargo.toml` (for example `0.5.1` or `0.6.0`).
* `{counter}` is a 1-based integer (`1`, `2`, `3`, ...) such as `v0.5.1-k.1`, `v0.5.1-k.2`, `v0.6.0-k.1`, or `v0.6.0-k.2`.
* **Counter reset rule:** Increment `{counter}` for each new tagged commit while `version` in `ipmi-rs\Cargo.toml` stays the same. Reset `{counter}` back to `1` whenever `version` in `ipmi-rs\Cargo.toml` changes.

To cut a new `k`-branch tag:

1. Check `version` under `[package]` in `ipmi-rs\Cargo.toml` and list existing tags for that version (`git tag -l "v<version>-k.*"`).
2. Choose `{counter} = 1` if no `v<version>-k.*` tag exists yet, or increment the highest existing `{counter}` by `1`.
3. Move entries from `# Unreleased` below into a new `# [<version>-k.<counter>](https://github.com/cataggar/ipmi-rs/tree/v<version>-k.<counter>)` section and commit `CHANGELOG-k.md` on `k`.
4. Create and push the tag:
   ```powershell
   git tag v<version>-k.<counter> <commit>
   git push origin v<version>-k.<counter>
   ```

# Unreleased

# [0.6.0-k.3](https://github.com/cataggar/ipmi-rs/tree/v0.6.0-k.3)

* Clarify consumer-facing `BREAKING:` notes under `0.6.0-k.2` in `CHANGELOG-k.md`. ([#81])

## `ipmi-rs`
* Detect direct 4-byte `CloseSession::by_id` (App `0x3C`, IPMI v2.0 Revision 1.1, §22.19) requests targeting BMC LUN 0 for the active `Rmcp` session across `send`/`recv`/`send_recv`/`send_recv_deadline`: retire `Rmcp`'s active state on success (`cc == 0`) or ambiguous post-send failure so `Drop` does not send a duplicate `Close Session` and subsequent `deactivate()` returns `DeactivationError::NotActive`, while keeping the session active and healthy when rejected (e.g. `0x87`/`0xD4`) or when closing a different session ID or handle. ([#85])
* Re-export `RequestedPrivilegeLevel` and `ReservedCallbackPrivilegeError` from `ipmi_rs::rmcp` and update internal RMCP and Tyan TSOL `SetSessionPrivilegeLevel` requests accordingly. ([#84])
* `Rmcp::channel_cipher_suites` and `CipherSuitePolicy::BestAvailable` now accept full 64-page (`0x00..=0x3F`, `1024`-byte) cipher-suite lists ending on a complete record boundary per IPMI v2.0 Revision 1.1 (§22.15, Table 22-17), fail closed with `IncompleteRecord` if byte `1024` cuts off mid-record, and reset the pre-session IPMB sequence budget before `BestAvailable` discovery so `Get Channel Authentication Capabilities` (`0x38`) no longer exhausts sequence `63` on page `0x3F`. ([#83])
* `CipherSuitePolicy::BestAvailable` now skips non-3/17 standard and OEM multi-algorithm cipher-suite records while still failing closed with `CipherSuiteListError::MismatchedAlgorithms` if a standard Suite 3 or Suite 17 record advertises multiple or non-matching algorithms. ([#82])

## `ipmi-rs-core`
* BREAKING: `SetSessionPrivilegeLevel` (App `0x3B`) now takes `RequestedPrivilegeLevel` (`Present` `0x00` via `SetSessionPrivilegeLevel::present()`, and `User`/`Operator`/`Administrator`/`OemProprietary` `0x02`–`0x05`) instead of `PrivilegeLevel`, making reserved request value `0x01` (`Callback`) unrepresentable per IPMI v2.0 Revision 1.1 (§22.18, Table 22-23). Adds `RequestedPrivilegeLevel`, `ReservedCallbackPrivilegeError` (for `TryFrom<PrivilegeLevel>`), and `SetSessionPrivilegeLevel::{new, present}` while keeping `IpmiCommand::Output = PrivilegeLevel` so responses on `Callback` sessions still parse cleanly. ([#84])
* BREAKING: `CipherSuiteRecord` now stores `integrity: Vec<u8>` and `confidentiality: Vec<u8>` (dropping `Copy`), and `CipherSuiteRecord::algorithms()` now returns `Option<[u8; 3]>` (`Some` only for an exact single integrity/confidentiality triple) to parse variable-length multi-algorithm standard (`0xC0`) and OEM (`0xC1`) cipher-suite records per IPMI v2.0 Revision 1.1 (§22.15, Table 22-18). `ChannelCipherSuites::parse_full_data` now also skips multi-algorithm and non-matching standard records, yielding only known standard suites whose single algorithm triple matches their definition. ([#82])

[#81]: https://github.com/cataggar/ipmi-rs/pull/81
[#82]: https://github.com/cataggar/ipmi-rs/pull/82
[#83]: https://github.com/cataggar/ipmi-rs/pull/83
[#84]: https://github.com/cataggar/ipmi-rs/pull/84
[#85]: https://github.com/cataggar/ipmi-rs/pull/85

# [0.6.0-k.2](https://github.com/cataggar/ipmi-rs/tree/v0.6.0-k.2)

* Merge 7 upstream commits from [`datdenkikniet/ipmi-rs`](https://github.com/datdenkikniet/ipmi-rs) (`2f7ab88..bcaf147`) into `k` and reconcile overlaps across group-extension/OEM `NetFn` variants, session privilege elevation, session close/deactivation, and FRU locator tests. ([#70])
* Add `CHANGELOG-k.md` with `k`-branch release history and `v{version}-k.{counter}` tagging instructions. ([#75])

## `ipmi-rs`
* BREAKING: `Rmcp` activation now automatically sends `Set Session Privilege Level` (`0x3B`) after RMCP+ `RAKP 4` and IPMI 1.5 `Activate Session` when requested privilege exceeds `User`, and can fail with `ActivationError::SetSessionPrivilegeLevel` or `ActivationError::SessionPrivilegeLevelMismatch` (closing the newly opened BMC session on failure or mismatch). ([#74])
* BREAKING: `Drop` on `Rmcp` now sends a bounded best-effort `Close Session` (`0x3C`) for active healthy sessions; callers closing the current session should call `Rmcp::deactivate()` (or `Rmcp::close()`) rather than sending a raw `CloseSession` directly. Also harden `Rmcp::deactivate` and `Rmcp::close`, plus bounded re-activation teardown using a reserved IPMB teardown sequence and BMC-reset health tracking. ([#70], [#74])
* Add credential-free pre-session `Rmcp::channel_authentication_capabilities` and `Rmcp::channel_cipher_suites` discovery helpers. ([#74])

## `ipmi-rs-core`
* BREAKING: Adopt `NetFn::GroupExtension` (`0x2C`/`0x2D`) and `NetFn::OemGroup` (`0x2E`/`0x2F`) across DCMI, HPM.1, PICMG/VITA group extensions, Intel Node Manager, and Sun ILOM while keeping vendor-specific `0x30..=0x3F` on `NetFn::Reserved`. ([#70])
* BREAKING: `SetSessionPrivilegeLevel` (App `0x3B`) renamed field `privilege` to `privilege_level` and renamed `SetSessionPrivilegeError` to `SetSessionPrivilegeLevelError` (replacing `InvalidLength`/`InvalidPrivilege` with `NotEnoughData`, `UnexpectedResponseLength`, and `InvalidLevel`, and adding typed `0x80`–`0x82` completion errors). ([#70], [#74])
* Fix `FruDeviceLocator` logical/physical flag decoding (`byte 2, bit 7`), channel upper-nibble extraction, minimum 11-byte payload validation, and re-export decoded public FRU locator types. ([#70])
* Add `CloseSession` (App `0x3C`) with 4-byte session ID and 5-byte IPMI 2.0 session handle support and typed `0x87`/`0x88` completion errors, plus typed `GetSessionInfo` (App `0x3D`). ([#70], [#74])
* Add `CipherSuitePayload` (`Ipmi`/`Sol`), `CipherSuiteRecord`, and fallible `ChannelCipherSuites::parse_records` for standard (`0xC0`) and OEM (`0xC1`) cipher-suite records. ([#74])

[#70]: https://github.com/cataggar/ipmi-rs/pull/70
[#74]: https://github.com/cataggar/ipmi-rs/pull/74
[#75]: https://github.com/cataggar/ipmi-rs/pull/75

# [0.6.0-k.1](https://github.com/cataggar/ipmi-rs/tree/v0.6.0-k.1)

Based on upstream [`0.6.0`](https://github.com/datdenkikniet/ipmi-rs/tree/v0.6.0) (`2f7ab88`) at commit `4b8d2bad895cbb64fe037734353501de8e7688e2`.

* Add cross-platform RMCP dependency configuration and Windows CI checks for RMCP-only builds. ([`39f1449`], [#67])
* Document `ipmitool` OEM command coverage and deferred routed Kontron FWUM support. ([#48], [#66])

## `ipmi-rs`
* rmcp: Implement RMCP+ cipher suite 17 (HMAC-SHA256 / SHA256-128 / AES-CBC-128) negotiation, RAKP handshake, key derivation, and encrypted session handling. ([#7])
* rmcp: Harden UDP session framing, datagram/deadline bounds, replay protection, and bounded late-reply draining before retiring requests. ([#10])
* rmcp: Configure RMCP+ privilege level, `Kg` key, secure cipher-suite selection policy, and early-exit handshake payload zeroization. ([#51])
* rmcp: Add optional `symcrypt-backend` and default-on `rustcrypto-backend` Cargo features with fail-closed build-time and runtime crypto backend selection. ([#11], [#69])
* rmcp: Support correlated single- and dual-hop IPMB bridging (`Send Message` / `Get Message`) over RMCP and RMCP+ without replaying bridged requests. ([#53])
* sol: Add bounded RMCP+ Serial-over-LAN (`SOL`) console capture and interactive session workflows, plus opt-in Tyan IPMI 1.5 `TSOL` sessions with admin-privilege checks and bounded keepalives. ([#12], [#56])
* connections: Add optional `serial` (Basic/Terminal/Direct UART) and Linux `ami-usb` local IPMI transports, retiring serial connections after ambiguous exchanges. ([#50])
* storage & sensors: Add high-level fallible repository and Device SDR iterators ([#40]), SEL traversal/mutation helpers ([#44]), checked FRU inventory reads and validated no-retry image transfers ([#47]), discrete sensor state helpers and threshold accessors ([#45]), and guarded PEF configuration workflows ([#39]).
* events: Add bounded platform event injection, local OpenIPMI event reception, and fallible SEL polling with gap and wrap detection. ([#57])
* management & networking: Add high-level helpers and guarded multi-step workflows for chassis power/boot (`chassis` example) ([#8], [#42]), BMC user and channel access management ([#41]), BMC GUID/self-test/global-enables/watchdog/system-info transactions ([#46]), bounded I2C master and paged SPD reads ([#43]), LAN/IPv6 configuration, alerts, and statistics ([#54]), DCMI and Intel Node Manager operations ([#55]), and HPM.1 firmware inventory, upload, activation, and rollback (`hpm-update` feature) ([#52]).
* oem: Add routed, identity-checked vendor workflows for Dell iDRAC ([#48], [#60]), Sun ILOM and Device SDR LED routing ([#48], [#61], [#64]), Intel ME inventory and firmware updates ([#58]), Kontron FWUM local inventory/updates (`kontron-fwum-update` feature) ([#62]), Kontron FRU serial/date updates and CP6012 boot control ([#48], [#63]), and Quanta Purley SEL memory location decoding ([#48], [#59]).

## `ipmi-rs-core`
* app: Add typed commands for BMC cold/warm reset ([#9]), user and channel access management ([#41]), BMC GUID, self-test results, BMC global enables, watchdog timer, and system info parameters ([#46]), I2C `Master Write-Read` and paged SPD decoding ([#43]), RMCP+ cipher suite discovery updates ([#7], [#51]), and Tyan TSOL authentication/payload primitives ([#56]).
* chassis: Add typed `GetChassisStatus`, `ChassisControl`, `GetSystemBootOptions`, `SetSystemBootOptions`, and remaining standard chassis/boot operations. ([#8], [#9], [#42])
* sensor & event: Expose discrete sensor states and typed sensor threshold get/set commands ([#45]), typed PEF capabilities and parameter commands ([#39]), and platform event message encoding ([#57]).
* storage: Add `ReserveSdr` and fallible repository/Device SDR record parsing ([#40]), SEL entry addition/deletion and SEL clock commands ([#44]), and typed FRU inventory area info, read/write commands, and multirecord/area decoders ([#47]).
* transport: Add typed RMCP+ SOL configuration and payload commands ([#12]) and complete typed LAN/IPv4/IPv6 configuration, Neighbor Discovery/SLAAC and DHCPv6 timing, alert destination, router, and LAN statistics commands ([#54]).
* extensions & firmware: Add typed DCMI and Intel Node Manager commands ([#55]), `group-extensions` feature with typed PICMG/ATCA and VITA 46.11 commands ([#49]), and `hpm-update` HPM.1 upgrade package validation and target commands ([#52]).
* oem: Add identity-checked OEM command primitives and wire decoders for Dell iDRAC ([#48], [#60]), Sun ILOM ([#48], [#61]), Intel ME ([#58]), Kontron FWUM and FRU/CP6012 ([#48], [#62], [#63]), and Quanta Purley SEL records ([#48], [#59]).

## `ipmi-rs-log`
* Add `Loggable` implementations for newly added SEL storage commands. ([#44])

[`39f1449`]: https://github.com/cataggar/ipmi-rs/commit/39f14498b91fd750d71651cd33fe985f6fce6d38
[#7]: https://github.com/cataggar/ipmi-rs/pull/7
[#8]: https://github.com/cataggar/ipmi-rs/pull/8
[#9]: https://github.com/cataggar/ipmi-rs/pull/9
[#10]: https://github.com/cataggar/ipmi-rs/pull/10
[#11]: https://github.com/cataggar/ipmi-rs/pull/11
[#12]: https://github.com/cataggar/ipmi-rs/pull/12
[#39]: https://github.com/cataggar/ipmi-rs/pull/39
[#40]: https://github.com/cataggar/ipmi-rs/pull/40
[#41]: https://github.com/cataggar/ipmi-rs/pull/41
[#42]: https://github.com/cataggar/ipmi-rs/pull/42
[#43]: https://github.com/cataggar/ipmi-rs/pull/43
[#44]: https://github.com/cataggar/ipmi-rs/pull/44
[#45]: https://github.com/cataggar/ipmi-rs/pull/45
[#46]: https://github.com/cataggar/ipmi-rs/pull/46
[#47]: https://github.com/cataggar/ipmi-rs/pull/47
[#48]: https://github.com/cataggar/ipmi-rs/pull/48
[#49]: https://github.com/cataggar/ipmi-rs/pull/49
[#50]: https://github.com/cataggar/ipmi-rs/pull/50
[#51]: https://github.com/cataggar/ipmi-rs/pull/51
[#52]: https://github.com/cataggar/ipmi-rs/pull/52
[#53]: https://github.com/cataggar/ipmi-rs/pull/53
[#54]: https://github.com/cataggar/ipmi-rs/pull/54
[#55]: https://github.com/cataggar/ipmi-rs/pull/55
[#56]: https://github.com/cataggar/ipmi-rs/pull/56
[#57]: https://github.com/cataggar/ipmi-rs/pull/57
[#58]: https://github.com/cataggar/ipmi-rs/pull/58
[#59]: https://github.com/cataggar/ipmi-rs/pull/59
[#60]: https://github.com/cataggar/ipmi-rs/pull/60
[#61]: https://github.com/cataggar/ipmi-rs/pull/61
[#62]: https://github.com/cataggar/ipmi-rs/pull/62
[#63]: https://github.com/cataggar/ipmi-rs/pull/63
[#64]: https://github.com/cataggar/ipmi-rs/pull/64
[#66]: https://github.com/cataggar/ipmi-rs/pull/66
[#67]: https://github.com/cataggar/ipmi-rs/pull/67
[#69]: https://github.com/cataggar/ipmi-rs/pull/69
