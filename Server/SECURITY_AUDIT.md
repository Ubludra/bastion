# BASTION security review — 0.11.0

Scope: source review of the included Python server, account registry, SQLite tenant databases, LAN TLS listener, Windows collector, backup tooling and browser panel. This is an engineering review, not a penetration test or certification.

## Current controls

- Dashboard binds to loopback only; server refuses a non-loopback dashboard host.
- LAN listener is separate, HTTPS-only, TLS 1.2 minimum, pinned to an explicitly provisioned private CA by the collector, and exposes only the allowlisted agent API routes.
- Passwords are PBKDF2-HMAC-SHA256 with per-user random salt and 600,000 iterations; login attempts are rate-limited per username.
- Browser session cookie is HttpOnly and SameSite=Strict; server validates Host/Origin and explicit company workspace headers.
- Company business data is stored in separate SQLite databases; account registry maps users, companies and memberships.
- Authorization is enforced on server routes for owner/admin/operator/viewer roles.
- Agent bearer tokens are stored as SHA-256 digests on the server and are scoped to a company database.
- API JSON bodies and selected fields have size/range validation; CSV formula-leading cells are escaped.
- Backup verification rejects path traversal, duplicate ZIP entries, checksum mismatch and SQLite integrity failures.

## Risks and required controls before production

| Risk | Current status | Required before production |
|---|---|---|
| Local dashboard is HTTP | Loopback only; local machine users/processes are in the trust boundary | Keep loopback-only or deploy behind a separately reviewed authenticated TLS reverse proxy |
| LAN endpoint auth uses bearer tokens | TLS CA pinning plus per-device token; no mTLS | Per-device one-time enrollment, rotation/revocation workflow, token storage protection |
| Company enrollment key is shared | Owner can rotate company key; existing tokens remain separate | Single-use, short-lived, per-device enrollment tokens |
| Endpoint token stored in local JSON | File ACL depends on Windows account and install location | Restrict ACLs to service identity; Windows Credential Manager/DPAPI protected secret storage |
| Backup contains databases and private TLS key | ZIP checksum and integrity validation; archive is not encrypted or signed | Encrypted backup at rest, separate key management, signed manifest, access audit and restore drills |
| Python collector is an interactive test agent | No Windows Service and no signed installer | Service identity, hardened installer, signed binaries/updates and upgrade rollback |
| SQLite local multi-tenant deployment | Per-company database isolation at application layer | Threat model, concurrency/load testing, immutable audit log and external backup strategy |
| Agent reports are self-reported | No cryptographic posture attestation | Treat all endpoint values as observations, not proof of compliance |
| No EDR/remediation | No remote execution or malware scanning | Keep scope explicit; any future remote action needs approval, RBAC, audit and strong command policy |

## Operational rules

1. Do not expose dashboard port 8765 or agent port 8443 to the public internet.
2. Restrict LAN port 8443 to trusted endpoint addresses on a private firewall profile.
3. Keep `data/`, `data/tls/server-key.pem`, agent token files and backup ZIPs outside source control and shared folders.
4. Stop server and agents before creating a cross-company consistent backup or restoring data.
5. Store backup checksums separately if tamper detection is required; the manifest is not digitally signed.
6. Revoke a compromised endpoint token and rotate the company enrollment key before re-enrollment.

## Conclusion

0.11.0 contains useful pilot-level controls and operational backup tooling, but it is not a production-hardened endpoint management platform. Physical Windows/LAN testing, installer/service work, secret protection and enrollment hardening remain release blockers for a general 1.0.0 release.


## 0.12.0 — endpoint enrollment and Windows service notes

- New endpoint enrollment keys are owner-issued, 256-bit random secrets, returned once, valid for 30 minutes and limited to one successful enrollment. Only SHA-256 digests are stored in the account registry. A short-lived atomic claim prevents concurrent redemption.
- The legacy company-wide enrollment-key endpoint remains for 0.11 compatibility. It should not be used for new deployments; remove it in a future breaking release after old endpoints have migrated.
- Windows service credentials use DPAPI `CRYPTPROTECT_LOCAL_MACHINE`; DPAPI alone does not restrict which local account can decrypt, so the ProgramData directory ACL is also restricted to SYSTEM and local Administrators. Local Administrators remain trusted principals.
- Service mode has no plaintext fallback. Failure to decrypt an existing token fails closed and does not trigger automatic re-enrollment.
- The service runs as LocalSystem and communicates only to the explicitly configured private HTTPS URL with the provisioned CA. No remote command execution, file transfer, arbitrary PowerShell, software installation or desktop control is exposed.
- Service notifications cross Session 0 using the Windows Terminal Services message API. They are interactive message dialogs, not toast notifications; no active console means no acknowledgement and the server queue is retained.
- Remaining deployment risks: pywin32 service installation and SCM recovery have not been executed on physical Windows in this build environment; DPAPI machine-scope round-trip, ACL correctness, session routing (including RDP), reboot recovery, profile inventory and real endpoint TLS must be verified on Windows 10/11 before production use.
