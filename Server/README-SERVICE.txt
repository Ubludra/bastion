BASTION Windows Service Agent 0.13.0
====================================

PURPOSE
-------
Runs the existing LAN collector in the background as an automatic Windows
service. Agent tokens and the one-time enrollment key are protected with
Windows DPAPI machine scope. The secret directory is ACL-restricted to
LocalSystem and local Administrators.

REQUIREMENTS
------------
- Windows 10/11.
- Python 3.10+ installed for all users (not only in a user's LocalAppData).
- A trusted BASTION HTTPS server and the public agent-ca.pem.
- pywin32 (installed by INSTALL-BASTION-SERVICE.bat).
- Local administrator rights for service installation.

FIRST INSTALL
-------------
1. In BASTION Organization, generate a one-time device enrollment key.
   It expires after 30 minutes and can enroll exactly one computer.
2. Run SETUP-LAN-AGENT.bat and verify the server CA fingerprint.
3. Run INSTALL-BASTION-SERVICE.bat as Administrator.
4. Paste the one-time device key when prompted. It is not placed in the
   command line or a plaintext config file.
5. The installer stores the key with DPAPI, installs BASTIONAgent as
   LocalSystem with Automatic startup, and starts it.
6. Check CHECK-BASTION-SERVICE.bat and the BASTION Assets page.

UPGRADING AN EXISTING 0.11.0 AGENT
---------------------------------
If data/lan-agent-<identity>.json exists, the installer migrates its token
into DPAPI-protected ProgramData and removes the old plaintext token only
after a successful decrypt/read-back check. In that case no new enrollment
key is required and the device keeps its existing server identity.

NOTIFICATIONS
-------------
A Windows service runs in Session 0 and cannot display a normal desktop
form. In service mode, administrator messages are delivered to the active
console session using the Windows Terminal Services message API. The user
must dismiss the message before the agent acknowledges it. If no interactive
console session exists, the message remains queued.

DATA LOCATIONS
--------------
Application: %ProgramFiles%\BASTION Agent
Protected config/token/logs: %ProgramData%\BASTION
The ProgramData directory is restricted to SYSTEM and Administrators.
Uninstalling the service retains ProgramData and does not revoke the server
token. If the owner revoked the old token, generate a fresh one-time device key
and run RENEW-BASTION-DEVICE-KEY.bat as Administrator. Confirm the old token
was revoked before replacing the DPAPI credential. Revoke the device
credential in BASTION before retiring the PC.

LIMITATIONS
-----------
This is a Windows service wrapper around the current Python collector, not
a native signed Windows agent. LocalSystem collection of HKCU software
differs from an interactive user's HKCU. Only loaded user profiles can be
enumerated by the service collector. Physical Windows installation,
service recovery, DPAPI, notification delivery and multi-PC operation must
be verified on actual Windows machines before production use.

The agent only collects inventory/telemetry/security posture and receives
plain-text administrator messages. It does not execute remote commands,
install/uninstall software, or control the desktop.

0.13.0: heartbeat reports agent version and execution mode. Existing credentials remain compatible. Stop the service before updating; keep ProgramData and the provisioned agent directory. Test the upgrade on one authorized PC first.
