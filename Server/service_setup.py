"""Elevated installation and migration of the BASTION Windows service agent."""
from __future__ import annotations

import argparse
import ctypes
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import dpapi_store
from network_transport import fingerprint, read_agent_config

ROOT = Path(__file__).resolve().parent
PROGRAM_DATA = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
PROGRAM_FILES = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
DATA_DIR = PROGRAM_DATA / "BASTION"
APP_DIR = PROGRAM_FILES / "BASTION Agent"
SERVICE_NAME = "BASTIONAgent"
RUNTIME_FILES = (
    "local_agent.py", "network_transport.py", "sensor_contract.py",
    "dpapi_store.py", "service_host.py", "service_setup.py",
)


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_checked(command: list[str], *, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def protect_existing_token(source_data: Path, destination: Path, server_url: str, ca_hash: str) -> bool:
    identity = hashlib.sha256((server_url + "|" + ca_hash).encode()).hexdigest()[:24]
    candidates = [
        source_data / f"lan-agent-{identity}.json",
        source_data / "local-agent.json",
    ]
    for candidate in candidates:
        if not candidate.is_file():
            continue
        payload = json.loads(candidate.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("token"), str):
            raise ValueError(f"Existing token file is invalid: {candidate.name}")
        dpapi_store.write_json(destination, payload)
        if dpapi_store.read_json(destination) != payload:
            raise RuntimeError("DPAPI migration verification failed.")
        # Remove the old plaintext token only after encrypted read-back succeeds.
        candidate.unlink()
        return True
    return False


def apply_private_acl(path: Path) -> None:
    # Inheritance is disabled: only LocalSystem and local Administrators can read secrets.
    run_checked([
        "icacls.exe", str(path), "/inheritance:r", "/grant:r",
        "SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F", "/T", "/C",
    ], timeout=60)


def copy_runtime() -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    for name in RUNTIME_FILES:
        source = ROOT / name
        if not source.is_file():
            raise FileNotFoundError(f"Required service file is missing: {name}")
        shutil.copy2(source, APP_DIR / name)


def service_command(*args: str) -> None:
    run_checked([sys.executable, str(APP_DIR / "service_host.py"), *args], timeout=120)


def wait_for_service_state(expected: str, timeout: int = 30) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = subprocess.run(["sc.exe", "query", SERVICE_NAME], capture_output=True, text=True, timeout=10)
        output = (result.stdout or "") + (result.stderr or "")
        if result.returncode and "1060" in output:
            return expected in ("ABSENT", "STOPPED")
        if expected == "RUNNING" and re.search(r"STATE\s*:\s*4\s+RUNNING", output):
            return True
        if expected == "STOPPED" and re.search(r"STATE\s*:\s*1\s+STOPPED", output):
            return True
        time.sleep(1)
    return False


def configure_recovery() -> None:
    # Service Control Manager restarts the service after unexpected failures.
    subprocess.run([
        "sc.exe", "failure", SERVICE_NAME, "reset=", "86400",
        "actions=", "restart/5000/restart/15000/restart/60000",
    ], check=False, capture_output=True, text=True, timeout=30)


def provision_one_time_key(key_path: Path, key: str) -> None:
    key = str(key).strip()
    if not 30 <= len(key) <= 128:
        raise ValueError("The one-time enrollment key must contain 30–128 characters.")
    dpapi_store.write_protected(key_path, key.encode("utf-8"))
    if dpapi_store.read_protected(key_path).decode("utf-8") != key:
        raise RuntimeError("DPAPI enrollment-key verification failed.")


def reenroll_service() -> int:
    """Replace a revoked service token after the company owner issues a fresh one-time key."""
    if os.name != "nt":
        print("Windows Service re-enrollment is available only on Windows.")
        return 2
    if not is_admin():
        print("Run RENEW-BASTION-DEVICE-KEY.bat as Administrator.")
        return 2
    if not (DATA_DIR / "agent-network.json").is_file() or not (DATA_DIR / "agent-ca.pem").is_file():
        raise FileNotFoundError("Service connection configuration is missing. Run the initial service installation first.")
    confirmation = input("Only continue after the owner revoked this PC's old token in BASTION. Type REENROLL to continue: ").strip()
    if confirmation != "REENROLL":
        print("Re-enrollment cancelled.")
        return 2
    subprocess.run(["sc.exe", "stop", SERVICE_NAME], capture_output=True, text=True, timeout=20)
    if not wait_for_service_state("STOPPED", timeout=20):
        raise RuntimeError("Could not stop BASTIONAgent before re-enrollment.")
    token_path = DATA_DIR / "agent-token.dpapi"
    key_path = DATA_DIR / "agent-enrollment-key.dpapi"
    for path in (token_path, key_path):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    key = getpass.getpass("Paste the new one-time device key after the owner revoked the old agent: ")
    provision_one_time_key(key_path, key)
    service_command("start")
    if not wait_for_service_state("RUNNING", timeout=30):
        raise RuntimeError("BASTIONAgent did not return to RUNNING. Check agent-service.log.")
    print("New one-time key installed with DPAPI. The service will register this endpoint again.")
    return 0


def install_service() -> int:
    if os.name != "nt":
        print("Windows Service installation is available only on Windows.")
        return 2
    if not is_admin():
        print("Run INSTALL-BASTION-SERVICE.bat as Administrator.")
        return 2
    local_appdata = os.environ.get("LOCALAPPDATA", "").lower()
    if local_appdata and str(Path(sys.executable)).lower().startswith(local_appdata):
        print("Install Python for all users (for example under Program Files) before installing a LocalSystem service.")
        return 2
    source_data = ROOT / "data"
    source_config = source_data / "agent-network.json"
    source_ca = source_data / "agent-ca.pem"
    if not source_config.is_file() or not source_ca.is_file():
        print("Run SETUP-LAN-AGENT.bat first and verify the server TLS fingerprint.")
        return 2

    url, ca_path, ca_hash = read_agent_config(ROOT)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    target_config = DATA_DIR / "agent-network.json"
    if target_config.exists():
        if json.loads(target_config.read_text(encoding="utf-8")) != json.loads(source_config.read_text(encoding="utf-8")):
            raise ValueError("ProgramData already contains a different server URL/configuration. Uninstall or reconfigure the service explicitly before switching servers.")
    else:
        shutil.copy2(source_config, target_config)
    if not (DATA_DIR / "agent-ca.pem").exists():
        shutil.copy2(source_ca, DATA_DIR / "agent-ca.pem")
    if fingerprint(DATA_DIR / "agent-ca.pem") != ca_hash:
        raise ValueError("ProgramData CA does not match the provisioned server fingerprint.")

    token_path = DATA_DIR / "agent-token.dpapi"
    key_path = DATA_DIR / "agent-enrollment-key.dpapi"
    migrated = False
    if not token_path.exists():
        migrated = protect_existing_token(source_data, token_path, url, ca_hash)
    if not token_path.exists() and not key_path.exists():
        key = getpass.getpass("Paste the one-time device enrollment key from BASTION: ").strip()
        if not 30 <= len(key) <= 128:
            raise ValueError("The one-time enrollment key must contain 30–128 characters.")
        provision_one_time_key(key_path, key)

    apply_private_acl(DATA_DIR)
    copy_runtime()

    # Reinstall the service entry if an earlier version exists, preserving ProgramData.
    subprocess.run(["sc.exe", "stop", SERVICE_NAME], capture_output=True, text=True, timeout=20)
    wait_for_service_state("STOPPED", timeout=20)
    subprocess.run([sys.executable, str(APP_DIR / "service_host.py"), "remove"], capture_output=True, text=True, timeout=60)
    wait_for_service_state("ABSENT", timeout=15)
    service_command("--startup", "auto", "install")
    subprocess.run(["sc.exe", "config", SERVICE_NAME, "start=", "auto", "obj=", "LocalSystem"], check=True, capture_output=True, text=True, timeout=30)
    configure_recovery()
    service_command("start")
    if not wait_for_service_state("RUNNING", timeout=30):
        raise RuntimeError("The Windows Service Control Manager did not report BASTIONAgent as RUNNING. Check Event Viewer and agent-service.log.")
    print("BASTION Endpoint Agent service installed and started.")
    print("Data and protected credentials:", DATA_DIR)
    print("Application files:", APP_DIR)
    print("Existing token migrated to machine-bound DPAPI:", "yes" if migrated else "not needed / first enrollment")
    print("Check status with CHECK-BASTION-SERVICE.bat.")
    return 0


def uninstall_service() -> int:
    if os.name != "nt":
        print("Windows Service removal is available only on Windows.")
        return 2
    if not is_admin():
        print("Run UNINSTALL-BASTION-SERVICE.bat as Administrator.")
        return 2
    subprocess.run(["sc.exe", "stop", SERVICE_NAME], capture_output=True, text=True, timeout=20)
    wait_for_service_state("STOPPED", timeout=20)
    result = subprocess.run([sys.executable, str(APP_DIR / "service_host.py"), "remove"], capture_output=True, text=True, timeout=60)
    if result.returncode:
        print(result.stdout or result.stderr)
        return result.returncode
    if not wait_for_service_state("ABSENT", timeout=15):
        raise RuntimeError("The Windows Service Control Manager still reports BASTIONAgent as installed.")
    print("BASTION service removed. Protected ProgramData and logs were retained.")
    print("Delete them manually only after you no longer need the device credential or diagnostics.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("install", "uninstall", "reenroll"))
    args = parser.parse_args()
    try:
        if args.action == "install":
            return install_service()
        if args.action == "reenroll":
            return reenroll_service()
        return uninstall_service()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"BASTION service setup failed: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
