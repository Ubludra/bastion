"""pywin32 service wrapper for the BASTION LAN endpoint collector."""
from __future__ import annotations

import os
import ntpath
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "BASTION"
SERVICE_NAME = "BASTIONAgent"
DISPLAY_NAME = "BASTION Endpoint Agent"

try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil
except ImportError:
    servicemanager = win32event = win32service = win32serviceutil = None


def python_executable() -> str:
    # pywin32 may host this module inside pythonservice.exe. Prefer the
    # machine-wide interpreter root, then fall back to a sibling python.exe.
    executable = sys.executable
    if ntpath.basename(executable).lower() == "pythonservice.exe":
        candidate = Path(sys.base_prefix) / "python.exe"
        if candidate.is_file():
            return str(candidate)
        executable = ntpath.join(ntpath.dirname(executable), "python.exe")
    return executable


if win32serviceutil is not None:
    class BASTIONAgentService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = DISPLAY_NAME
        _svc_description_ = "Collects endpoint inventory and security posture and sends it to the authorized BASTION server over verified TLS."

        def __init__(self, args):
            super().__init__(args)
            self.stop_event = win32event.CreateEvent(None, 0, 0, None)
            self.child = None
            self.log_stream = None

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.stop_event)
            if self.child and self.child.poll() is None:
                try:
                    self.child.terminate()
                except OSError:
                    pass

        def SvcDoRun(self):
            servicemanager.LogInfoMsg("BASTION Endpoint Agent service starting.")
            self.run_worker()
            servicemanager.LogInfoMsg("BASTION Endpoint Agent service stopped.")

        def run_worker(self):
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            log_path = DATA_DIR / "agent-service.log"
            if log_path.exists() and log_path.stat().st_size > 5 * 1024 * 1024:
                rotated = DATA_DIR / "agent-service.log.1"
                try:
                    if rotated.exists():
                        rotated.unlink()
                    log_path.replace(rotated)
                except OSError:
                    pass
            env = os.environ.copy()
            env["BASTION_DATA_DIR"] = str(DATA_DIR)
            env["BASTION_DPAPI_MODE"] = "1"
            env["BASTION_SERVICE_MODE"] = "1"
            command = [
                python_executable(), str(ROOT / "local_agent.py"),
                "--lan", "--service-worker", "--interval", "10",
            ]
            backoff = 5
            with log_path.open("a", encoding="utf-8", errors="replace") as log:
                while True:
                    if win32event.WaitForSingleObject(self.stop_event, 0) == win32event.WAIT_OBJECT_0:
                        break
                    log.write(f"\\n[BASTION SERVICE] Starting worker: {time.strftime('%Y-%m-%d %H:%M:%S')}\\n")
                    log.flush()
                    try:
                        self.child = subprocess.Popen(
                            command, cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL,
                            stdout=log, stderr=subprocess.STDOUT,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                        )
                    except OSError as exc:
                        log.write(f"[BASTION SERVICE] Worker launch failed: {exc}\\n")
                        log.flush()
                        self.child = None
                    if self.child is not None:
                        while self.child.poll() is None:
                            if win32event.WaitForSingleObject(self.stop_event, 1000) == win32event.WAIT_OBJECT_0:
                                try:
                                    self.child.terminate()
                                    self.child.wait(timeout=10)
                                except Exception:
                                    try:
                                        self.child.kill()
                                    except Exception:
                                        pass
                                self.child = None
                                return
                        code = self.child.returncode
                        log.write(f"[BASTION SERVICE] Worker exited with code {code}. Restarting after backoff.\\n")
                        log.flush()
                        self.child = None
                    if win32event.WaitForSingleObject(self.stop_event, backoff * 1000) == win32event.WAIT_OBJECT_0:
                        break
                    backoff = min(60, backoff * 2)


def main():
    if os.name != "nt":
        print("BASTION Windows Service can only be installed and run on Windows.")
        return 2
    if win32serviceutil is None:
        print("pywin32 is missing. Run INSTALL-BASTION-SERVICE.bat first.")
        return 2
    win32serviceutil.HandleCommandLine(BASTIONAgentService)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
