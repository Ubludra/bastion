BASTION LAN Agent 0.13.0

See README.md, section "Windows Service Agent 0.12.0", for the supported
installation path.

For interactive/manual mode:
1. Run SETUP-LAN-AGENT.bat and verify the server CA SHA256 fingerprint.
2. Run COLLECT-LAN-PC.bat.
3. Enter a one-time device key generated in Organization → Register a computer.

For unattended background mode:
1. Complete SETUP-LAN-AGENT.bat.
2. Install Python for all Windows users.
3. Run INSTALL-BASTION-SERVICE.bat as Administrator.
4. Paste the one-time endpoint key when prompted.

The service stores its Bearer token and pending enrollment key with Windows
DPAPI machine scope in %ProgramData%\BASTION. The directory ACL is restricted
to LocalSystem and local Administrators.

Do not copy endpoint token files between computers. Do not copy the server
private TLS key to an endpoint. The agent communicates only through the
certificate-verified HTTPS LAN listener and does not execute remote commands.
