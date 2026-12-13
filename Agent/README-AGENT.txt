BASTION LAN Agent 0.13.0
=========================

This archive contains endpoint collector and Windows service files only.
It does NOT contain the BASTION server, company databases, admin panel or
server private TLS key.

FIRST-TIME CONNECTION
---------------------
1. In BASTION Organization, choose "Generate one-time device key".
   The key expires after 30 minutes and can enroll exactly one computer.
2. Copy ONLY the public agent-ca.pem from the server. Obtain its SHA256
   fingerprint from the administrator through a separate trusted channel.
3. Run SETUP-LAN-AGENT.bat and verify the HTTPS URL and CA fingerprint.
4. Choose one mode:
   - Interactive: run COLLECT-LAN-PC.bat and paste the one-time device key.
   - Background: install Python 3.10+ for all Windows users, then run
     INSTALL-BASTION-SERVICE.bat as Administrator. Paste the one-time key
     when prompted.
5. Check the computer in BASTION Assets.

UPGRADING AN EXISTING 0.11 AGENT TO THE WINDOWS SERVICE
-------------------------------------------------------
1. Stop the old COLLECT-LAN-PC.bat process.
2. Extract this archive over the existing agent folder. Preserve its data
   directory, which contains the public CA/config and old endpoint token.
3. Run INSTALL-BASTION-SERVICE.bat as Administrator.
4. The installer migrates the old token into DPAPI only after verifying that
   it can decrypt the saved ciphertext. It removes the plaintext token only
   after that check succeeds; no new enrollment is required.
5. Verify the service with CHECK-BASTION-SERVICE.bat.

SECURITY AND STORAGE
--------------------
- The service is named BASTIONAgent and runs as LocalSystem with Automatic
  startup through pywin32.
- Agent token and any pending one-time key are protected by Windows DPAPI
  machine scope in %ProgramData%\BASTION.
- The ProgramData directory ACL is restricted to LocalSystem and local
  Administrators. Local Administrators remain trusted principals.
- TLS uses the explicitly provisioned public CA. The endpoint does not receive
  the server private key.
- The service runs in Session 0. Administrator messages are displayed in the
  active console session via the Windows Terminal Services message API. This
  is a dialog, not a toast. If there is no active console session, the message
  remains queued.
- To re-enroll after the owner revoked the old token in BASTION, generate a
  fresh one-time key and run RENEW-BASTION-DEVICE-KEY.bat as Administrator.
  Confirm the old token was revoked before replacing the local credential.
- UNINSTALL-BASTION-SERVICE.bat removes the service but retains protected
  ProgramData. Revoke the endpoint token in BASTION before retiring the PC.

LIMITATIONS
-----------
This is a Python prototype service wrapper, not a signed native Windows agent.
It collects inventory, telemetry and read-only Windows security posture and
receives plain-text administrator messages. It does not execute remote
commands, install/uninstall software or control the desktop.
Physical Windows validation is still required for service startup, DPAPI,
ACLs, WTS notifications, reboot recovery and multi-PC operation.

0.13.0: reports version and mode. Existing tokens remain compatible. Stop existing collector/service first, preserve data and ProgramData, then upgrade. Verify one Windows endpoint before rolling out.
