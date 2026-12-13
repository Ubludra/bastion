# BASTION 1.0.0 — acceptance checklist

This checklist is intentionally not marked complete by automated tests alone. A release candidate is ready for 1.0.0 only after the Windows and LAN checks below are completed on the target machines.

## Automated checks

- [x] Python unit tests: 87 passing in the development environment.
- [x] Python compilation for all server, agent, maintenance and test modules.
- [x] JavaScript syntax check with Node.js.
- [x] Assets page smoke test in Chromium using a mocked API response; unknown CPU/RAM values render as `—`.
- [x] SQLite backup, checksum verification, restore and rollback-folder tests.
- [x] SQLite migration tests for existing 0.10.0 company databases.
- [x] Cross-company authorization, agent token isolation and RBAC regression suite.
- [x] ZIP traversal, duplicate-entry and tampered-checksum rejection tests.

## Required Windows acceptance tests

- [ ] Install/use supported Python 3.10+ on a clean Windows 10/11 machine.
- [ ] Run `CHECK-DATA.bat` against an existing 0.10.0 data folder.
- [ ] Run `BACKUP-DATA.bat`; verify the resulting archive with `VERIFY-BACKUP.bat`.
- [ ] Restore into a disposable test copy; verify users, companies, computers, telemetry, software, comments, messages, policies and TLS files.
- [ ] Run `start.bat` and `START-LAN.bat`; confirm preflight checks do not block healthy databases.
- [ ] Run the local collector and verify CPU/RAM values; confirm unavailable values show `—`, while measured `0%` remains `0%`.
- [ ] Confirm CPU fallback through `Get-Counter` on a machine where the WMI performance class is unavailable.
- [ ] Confirm CPU temperature with LibreHardwareMonitor installed and without it.
- [ ] Connect at least two physical Windows endpoints through the pinned private LAN CA.
- [ ] Verify that the agent listener rejects browser sessions, panel endpoints and untrusted certificates.
- [ ] Send a message to an endpoint and confirm the Windows desktop notification appears in an interactive user session.
- [ ] Restart the server and endpoints; confirm reconnection without duplicate devices.
- [ ] Verify Windows Firewall is limited to the intended private LAN profile and endpoint source addresses.

## Release blockers / known omissions

- No Windows Service installer yet; collector runs in an interactive session.
- No signed installer or signed update packages.
- No per-endpoint one-time enrollment keys; company enrollment key remains shared until rotation.
- No mTLS; endpoint identity is based on bearer token over pinned TLS.
- Backup ZIP is not encrypted and contains secrets; protect it with disk encryption and filesystem ACLs.
- No tested production deployment, internet exposure, high availability or multi-server replication.
- The included Python agent uses `test-only-v1`; it is not the recovered C++ Agent/Core protocol.
- No remote command execution, software deployment, malware scanning or remediation.

## Release decision

Do not label BASTION 1.0.0 as production-ready until every required Windows acceptance test is either passed or explicitly removed from the supported scope. The 0.11.0 build is a stabilization candidate for a controlled private-LAN pilot.


## 0.12.0 — Windows service and endpoint enrollment

- [ ] Install on a physical Windows 10/11 PC using all-users Python and pywin32.
- [ ] Verify `BASTIONAgent` starts automatically after reboot and runs as LocalSystem.
- [ ] Verify an individual enrollment key expires after 30 minutes and cannot enroll a second PC.
- [ ] Verify the endpoint Bearer token and pending enrollment key are DPAPI machine-protected.
- [ ] Verify ProgramData ACL is limited to SYSTEM and local Administrators.
- [ ] Upgrade a 0.11.0 endpoint and confirm token migration without re-enrollment.
- [ ] Verify service-session messages reach the active console and remain queued with no active user.
- [ ] Verify service restart after worker crash and token revocation behavior.
- [ ] Verify inventory coverage for loaded user profiles and HKLM.

## 0.13.0 agent fleet
- [x] Server API regression: 110 passed, 1 Windows-only skipped.
- [x] Mocked Chromium UI smoke: filtering, key issue/revoke, legacy key disable.
- [ ] Windows service upgrade on one real endpoint: same identity, reported version 0.13.0 and mode service; verify post-reboot connection.
- [ ] Pilot on multiple authorized PCs, verify freshness and isolation.
