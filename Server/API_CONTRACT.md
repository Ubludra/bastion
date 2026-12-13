# BASTION Mini MVP — test API contract

Version: `test-only-v1` (BASTION application `0.13.0`)

This contract is only for the included Python local collector and simulator. It is **not** the recovered C++ Agent/Core protocol.

## Read endpoints

- `GET /api/v1/health`
- `GET /api/v1/overview`
- `GET /api/v1/devices`
- `GET /api/v1/device?id=<device_id>` — device, hardware, latest telemetry, installed software, and up to 360 recent telemetry samples
- `GET /api/v1/alerts`
- `GET /api/v1/software`
- `GET /api/v1/activity`
- `GET /api/v1/contract`
- `POST /api/v1/device/update` — `{device_id, display_name, department}`
- `POST /api/v1/device/comment` — `{device_id, comment}`; appends an internal administrator comment
- `POST /api/v1/device/message` — `{device_id, message}`; queues a text message for a registered endpoint
- `GET /api/v1/test-agent/messages` — authenticated; returns pending messages for the calling agent only
- `POST /api/v1/test-agent/messages/ack` — authenticated; `{message_id}`; marks only the caller's message as delivered

## Test-agent endpoints

### Enroll

`POST /api/v1/test-agent/enroll`

The optional `agent_type` is `local-collector`, `windows-service` or `agent-simulator`. The default is `agent-simulator`.

```json
{
  "enrollment_key": "<single-use endpoint key or legacy company key>",
  "hostname": "WORKSTATION-01",
  "vendor": "Dell Inc.",
  "username": "user",
  "os_family": "Windows",
  "os_version": "Microsoft Windows 11 Pro",
  "ip": "192.168.1.25",
  "serial": "SYSTEM-SERIAL",
  "location": "",
  "agent_type": "local-collector"
}
```

Returns a one-time Bearer token. The server stores only its SHA-256 digest. The Windows service stores its token encrypted with Windows DPAPI machine scope in `%ProgramData%/BASTION`; the directory ACL is restricted to SYSTEM and Administrators.

### Heartbeat

`POST /api/v1/test-agent/heartbeat`

Header: `Authorization: Bearer <token>`

```json
{"cpu": 18, "ram": 42, "ip": "192.168.1.25"}
```

### Software inventory

`POST /api/v1/test-agent/inventory`

Header: `Authorization: Bearer <token>`

```json
{
  "items": [
    {
      "name": "Python",
      "version": "3.12",
      "publisher": "Python Software Foundation",
      "risk": "low",
      "install_date": "20260401",
      "scope": "Machine"
    }
  ]
}
```

Each inventory submission replaces that device's software snapshot. Up to 2000 records are accepted. `install_date` and `scope` are optional.

### Hardware inventory

`POST /api/v1/test-agent/hardware`

Header: `Authorization: Bearer <token>`

```json
{
  "hardware": {
    "machine": {"manufacturer": "Dell", "model": "OptiPlex"},
    "cpu": [{"name": "CPU model", "cores": 8, "logical_processors": 16}],
    "memory": {"total_bytes": 34359738368, "modules": []},
    "gpu": [],
    "physical_disks": [],
    "volumes": [],
    "network_adapters": [],
    "monitors": [],
    "motherboard": {},
    "bios": {},
    "operating_system": {}
  }
}
```

### Telemetry

`POST /api/v1/test-agent/telemetry`

Header: `Authorization: Bearer <token>`

```json
{
  "cpu_percent": 18.5,
  "ram_percent": 42.1,
  "ram_used_bytes": 14495514624,
  "ram_total_bytes": 34359738368,
  "cpu_temp_c": 58.0,
  "gpu_percent": 31.0,
  "gpu_temp_c": 47.0,
  "disk_read_bytes_sec": 2048,
  "disk_write_bytes_sec": 1024,
  "network_in_bytes_sec": 4096,
  "network_out_bytes_sec": 2048,
  "uptime_seconds": 86400,
  "sensor_provider": "LibreHardwareMonitor",
  "sensor_status": "available"
}
```

`cpu_temp_c` and `gpu_temp_c` may be `null`. Allowed `sensor_status`: `available`, `requires_admin`, `not_installed`, `unavailable`, `unknown`, `web_server_unavailable`, `auth_required`, `cpu_sensor_unavailable`.

### Finding

`POST /api/v1/test-agent/finding`

Header: `Authorization: Bearer <token>`

```json
{"title": "Test finding", "level": "medium", "description": "Simulated event"}
```

## Security boundaries

- Server binds to `127.0.0.1` by default.
- Enrollment requires a randomly generated company-specific key. The former global default is rejected.
- Company login, staff RBAC and isolated company data are supported; optional agent-only TLS; no remote command execution or production hardening.
- Do not expose this server to a LAN or the Internet.
- Do not point the recovered C++ Agent at these test routes until its actual client routes and payload schemas are inspected and reviewed.


## CPU/GPU temperature collection

The local Windows collector supports legacy LibreHardwareMonitor/OpenHardwareMonitor WMI where available and falls back to LibreHardwareMonitor's local Prometheus endpoint (`http://127.0.0.1:8085/metrics`). For LibreHardwareMonitor 0.9.5+, enable `Options → Remote Web Server → Run`. Override the endpoint with `BASTION_LHM_METRICS_URL` if needed. The collector does not invent temperature values; missing sensors remain `null`. Do not add an inbound firewall allow rule for TCP 8085; the local collector only needs loopback access.


## Device management and messaging

The `devices` table receives additive `display_name` and `department` columns. The display name is an administrator-facing alias only; the original Windows hostname remains the agent identity and is never changed by this API.

`device_comments` stores append-only administrator comments with timestamps. `device_messages` stores text messages and delivery state (`pending` or `delivered`). Offline devices retain pending messages. The local Windows collector polls its authenticated inbox in a separate worker, independent of telemetry, and displays one message at a time in a native Windows Forms notification window. It acknowledges only after a Shown marker and successful process exit. This is not a read receipt.

Message bodies are limited to 1,000 characters and the server permits at most 50 pending messages per endpoint. Messages are plain text only; there is no remote command execution or file transfer.

Administrator-facing endpoints require a valid company session and permitted role and scope to the active company. The admin listener remains loopback-only. A separately enabled LAN TLS listener exposes only the agent allowlist. Do not expose either listener to the Internet.

## Account and organization API (0.6.0)

- POST `/api/v1/auth/register` and `/api/v1/auth/login`: `{username,password}`. Response sets an HttpOnly, SameSite=Strict session cookie.
- GET `/api/v1/auth/session`: authenticated status, username, accessible companies and active company, each with role.
- POST `/api/v1/auth/logout`: revoke current session.
- POST `/api/v1/company/create`: `{name}`; first company of the first registered user claims the legacy database. Other companies have independent empty database files.
- POST `/api/v1/company/select`: `{company_id}`; owner or member of selected company.
- POST `/api/v1/company/agent-key`: owner-only; returns a single-use endpoint key `{id,key,expires_at,uses}` valid for 30 minutes.
- POST `/api/v1/company/enrollment-key`: legacy company-wide key rotation retained for 0.11 compatibility; new endpoints should use the one-time endpoint key.
- GET `/api/v1/organization`: rooms and chains of active company.
- POST `/api/v1/organization/room`: `{name,department}`.
- POST `/api/v1/organization/chain`: `{name,room_id}`.
- POST `/api/v1/device/update`: existing fields plus optional `room_id`, `chain_id`, `chain_position` (integer 0–100000). Chain must belong to selected room. Department is derived from room if assigned.
- POST `/api/v1/device/revoke-agent`: `{device_id}`; revokes token and leaves device record intact.

Company-scoped administrative writes require header `X-BASTION-Company` matching active session company. GET endpoints reject a mismatching nonempty company header. JSON-only POST, allowed local Host and same-origin checks protect the loopback HTTP boundary. Agent endpoints are routed by company-specific enrollment key or existing Bearer token, not by browser cookies. Identical hostnames may exist in separate companies; an already enrolled hostname in the same company cannot be taken over through enrollment.

Legacy tokens are recognized after the first company claims the old database. No network hosting is provided.

## Team and RBAC

- GET `/api/v1/company/team`: owner only; members, invitation metadata and recent access history. No plaintext invitation codes are returned here.
- POST `/api/v1/company/invite`: `{username,role}`; owner only; returns one-time `{id,code,expires}` (24h).
- POST `/api/v1/company/join`: `{code}`; authenticated account, no active company required. Code is bound to the username, expires and is consumed atomically.
- POST `/api/v1/company/member/role`: `{user_id,role}`; owner only.
- POST `/api/v1/company/member/remove`: `{user_id}`; owner only.
- POST `/api/v1/company/invite/revoke`: `{id}`; owner only.

Roles: owner (all supported actions), admin (device metadata, room/chain creation, comments/messages), operator (comments/messages), viewer (read only). All roles read the company's device data; staff management, enrollment key rotation and agent credential revocation are owner-only. Owner cannot be removed or downgraded by staff endpoints. Role and membership are loaded from storage on each new request; already-running requests may complete. Comment and message author fields are derived from the session, not client payload. Legacy records retain blank author. Audit is limited to membership and invitation events and is not tamper-proof.

## 0.7.0 transport

Default HTTP loopback protocol unchanged. Optional HTTPS listener on configured private IPv4:8443 accepts only GET health/messages and POST enroll/heartbeat/inventory/hardware/telemetry/finding/messages/ack. Non-agent routes return 403. The agent validates the certificate chain and IP against a provisioned CA. No admin sessions on LAN listener. The local health response includes `agent_network` (null if disabled). LAN health returns `mode: lan-agent-tls`. Existing company keys and token authorization remain unchanged.

## 0.8.0 Software catalog and policies

Dashboard routes (authenticated active company; never exposed on agent-only TLS listener):
- GET `/api/v1/software/catalog?source=real|test|all` — unique software families, observed versions and counts, device coverage; defaults to real.
- GET `/api/v1/software/detail?id=<family_id>&source=real` — current reported installations for that family.
- GET `/api/v1/software/history?source=real` — up to 200 snapshot changes.
- POST `/api/v1/software/policy` — owner/admin only, JSON `{id, policy, approved_version, note}`. Policy must be unclassified, approved, review or prohibited. Version is an optional exact string. No execution or enforcement.

A family id is SHA256 of normalized name/publisher. It is not a trusted package identifier or vulnerability identifier. A scan is a full snapshot; first successful submission is baseline and later submissions record observed additions/removals transactionally. Empty successful snapshots are valid; failed submissions roll back. New collector rejects incomplete/oversized results. Existing agent endpoints unchanged.

## 0.9.0 Endpoint security posture

- `POST /api/v1/test-agent/security` (Bearer token, local or verified agent TLS listener): `{"controls":{"firewall_domain":true,"firewall_private":true,"firewall_public":true,"defender_realtime":null,"bitlocker_system":null,"secure_boot":null}}`. All six keys required; values boolean or null. Server records receipt time; malformed snapshots do not replace previous data. Demo and simulator endpoints rejected.
- `GET /api/v1/security`: authenticated company workspace, returns rules, devices, incidents, max_age_seconds. Not accessible via LAN agent listener.
- `POST /api/v1/security/policy`: Owner/Admin, company header, JSON `{"control":"firewall_public","enabled":true,"severity":"high"}`. Allowed severity low/medium/high/critical. No OS changes.
- Current observations expire after 900 seconds. Unknown or stale reports do not resolve active violations. Disabling a rule closes its incidents as Policy disabled; a later confirmed violation creates a new incident.

## 0.10.0 Reporting (dashboard only)

- `GET /api/v1/reports?days=7` — current fleet, department breakdown, software coverage, fresh CPU/RAM averages with sample counts, new policy incidents by current severity and observed hourly fleet history. `days` is 1, 7 or 30; default 7.
- `GET /api/v1/reports/export?kind=assets&days=7` — CSV attachment, UTF-8 BOM, max 10,000 rows, 413 if exceeded. `kind`: assets, security, incidents, software, history. Invalid values return 400.
- Both require authenticated company membership and matching explicit `X-BASTION-Company` header; all company roles may read/export. No access via agent listener. Real endpoints only. No agent protocol changes. Current counts are independent of period. History is collected hourly while server is running; 30-day retention, no synthetic backfill.


## 0.11.0 telemetry semantics

- Heartbeat `cpu` and `ram` are optional. If omitted or null, the server updates liveness/IP only and preserves the last known measurements.
- Telemetry `cpu_percent` and `ram_percent` are nullable. Null means unavailable, not zero. A numeric `0` is a valid measured value.
- The Assets API returns null for CPU/RAM until the first valid measurement is received; after that, unavailable samples do not overwrite the last known displayed values. Detailed telemetry continues to expose null for the current sample.


## One-time endpoint enrollment (0.12.0)

- Owner-only `POST /api/v1/company/agent-key` returns `{id,key,expires_at,uses}`.
- The raw key is returned once, expires after 30 minutes, and can enroll exactly one endpoint.
- The registry stores only a SHA-256 digest. An atomic, short-lived claim prevents concurrent use of the same key.
- Legacy 0.11 company-wide enrollment keys remain accepted for compatibility, but new Windows service installations should use one-time endpoint keys.
- The endpoint agent receives a separate Bearer credential after enrollment; the server stores only its digest.

## Windows service agent (0.12.0)

- `BASTIONAgent` runs as LocalSystem with Automatic startup through pywin32.
- The service worker communicates only over the provisioned, certificate-verified HTTPS LAN endpoint.
- Bearer token and pending one-time enrollment key are protected with Windows DPAPI `CRYPTPROTECT_LOCAL_MACHINE`; no plaintext fallback is permitted.
- `%ProgramData%/BASTION` is ACL-restricted to LocalSystem and local Administrators.
- The service runs in Session 0. Administrator messages are sent to the active console session through the Windows Terminal Services message API; if no active console session exists or the user does not acknowledge the dialog, the message remains queued.
- Existing 0.11 plaintext per-agent token files are migrated only after DPAPI encrypt/decrypt verification, then removed.
- The service wrapper restarts an unexpectedly exited collector with bounded backoff. The SCM is configured for automatic startup and recovery.
- This remains a Python prototype, not a signed native Windows agent. Install Python for all users and pywin32. Validate service installation, DPAPI, session notification, user-profile inventory and recovery on real Windows endpoints before production use.

## 0.13.0 — Agent diagnostics

- Optional heartbeat fields: `agent_version` numeric major.minor.patch and `agent_mode` (`interactive` or `service`); supply both or neither. Older clients need no changes. Latest self-reported metadata is retained and timestamped.
- GET `/api/v1/agents`: current company, all roles, excludes demo and simulator. Returns connection state (registered + contact within 120 s), last-reported version/mode, target version, separate snapshot timestamps and freshness. No raw credentials.
- GET `/api/v1/company/agent-keys`: owner only; recent key metadata, no secrets/hashes.
- POST `/api/v1/company/agent-key/revoke` with `{id}`: owner only; 409 if not pending (including an active registration claim).
- POST `/api/v1/company/legacy-key/disable` with `{}`: owner only; disables future use of reusable company key without revoking issued credentials. In-flight enrollment may complete; legacy rotation remains available through the existing API.
- Administrative write requests require matching workspace header. These endpoints are not exposed by the agent TLS listener.
