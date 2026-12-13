from __future__ import annotations

import argparse
import hashlib
from network_transport import canonical_url, opener, read_agent_config, tls_context
import ctypes
import getpass
import json
import os
import re
import socket
import subprocess
import sys
import time
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from sensor_contract import SENSOR_STATUSES
import dpapi_store

ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("BASTION_DATA_DIR", str(ROOT / "data")))
TOKEN_PATH = DATA_DIR / "local-agent.json"
AGENT_CA = None
LAN_MODE = False
DPAPI_MODE = os.environ.get("BASTION_DPAPI_MODE") == "1"
SERVICE_MODE = os.environ.get("BASTION_SERVICE_MODE") == "1"
AGENT_VERSION = "0.13.0"
ENROLLMENT_KEY = os.environ.get("BASTION_ENROLLMENT_KEY", "")

# Read-only posture sampling. Provider failures remain null.
SECURITY_PS = r"""
$ErrorActionPreference = 'Stop'
$r = [ordered]@{ firewall_domain=$null; firewall_private=$null; firewall_public=$null; defender_realtime=$null; bitlocker_system=$null; secure_boot=$null }
try {
  foreach ($profile in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
    $key = 'firewall_' + ([string]$profile.Name).ToLowerInvariant()
    if ($r.Contains($key)) {
      if ([string]$profile.Enabled -eq 'True') { $r[$key]=$true }
      elseif ([string]$profile.Enabled -eq 'False') { $r[$key]=$false }
    }
  }
} catch {}
try { $v=Get-MpComputerStatus -ErrorAction Stop; if ($v.RealTimeProtectionEnabled -is [bool]) { $r.defender_realtime=$v.RealTimeProtectionEnabled } } catch {}
try {
  $v=Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
  if ([string]$v.ProtectionStatus -eq 'On') { $r.bitlocker_system=$true }
  elseif ([string]$v.ProtectionStatus -eq 'Off') { $r.bitlocker_system=$false }
} catch {}
try { $v=Confirm-SecureBootUEFI -ErrorAction Stop; if ($v -is [bool]) { $r.secure_boot=$v } } catch {}
$r | ConvertTo-Json -Compress
"""
SECURITY_FIELDS = ('firewall_domain','firewall_private','firewall_public','defender_realtime','bitlocker_system','secure_boot')


def collect_security():
    sample=powershell(SECURITY_PS, timeout=40)
    if not isinstance(sample,dict) or set(sample)!=set(SECURITY_FIELDS) or any(v is not None and type(v) is not bool for v in sample.values()):
        raise RuntimeError('Invalid security snapshot; previous observation retained')
    return sample


HARDWARE_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$bios = Get-CimInstance Win32_BIOS
$board = Get-CimInstance Win32_BaseBoard
$cpus = @(Get-CimInstance Win32_Processor | ForEach-Object {
  [ordered]@{ name=$_.Name; cores=$_.NumberOfCores; logical_processors=$_.NumberOfLogicalProcessors; max_clock_mhz=$_.MaxClockSpeed; manufacturer=$_.Manufacturer }
})
$memoryTypeNames = @{20='DDR';21='DDR2';24='DDR3';26='DDR4';30='LPDDR4';34='DDR5';35='LPDDR5'}
$memoryModules = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
  $typeCode = [int]$_.SMBIOSMemoryType
  $typeName = if ($memoryTypeNames.ContainsKey($typeCode)) { $memoryTypeNames[$typeCode] } elseif ($typeCode -gt 0) { "SMBIOS $typeCode" } else { 'Unknown' }
  [ordered]@{ capacity_bytes=[int64]$_.Capacity; memory_type=$typeName; speed_mhz=$_.Speed; configured_speed_mhz=$_.ConfiguredClockSpeed; manufacturer=$_.Manufacturer; part_number=$_.PartNumber; slot=$_.DeviceLocator; form_factor=$_.FormFactor }
})
$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object {
  [ordered]@{ name=$_.Name; driver_version=$_.DriverVersion; adapter_ram_bytes=$_.AdapterRAM; video_processor=$_.VideoProcessor }
})
$physicalDisks = @(Get-CimInstance Win32_DiskDrive | ForEach-Object {
  [ordered]@{ model=$_.Model; size_bytes=[int64]$_.Size; interface=$_.InterfaceType; media_type=$_.MediaType; serial=$_.SerialNumber }
})
$volumes = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
  [ordered]@{ device_id=$_.DeviceID; label=$_.VolumeName; filesystem=$_.FileSystem; size_bytes=[int64]$_.Size; free_bytes=[int64]$_.FreeSpace }
})
$networks = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | ForEach-Object {
  [ordered]@{ description=$_.Description; mac=$_.MACAddress; ipv4=@($_.IPAddress | Where-Object { $_ -match '^\d+\.' }); gateway=@($_.DefaultIPGateway) }
})
$monitors = @(Get-CimInstance Win32_DesktopMonitor | ForEach-Object {
  [ordered]@{ name=$_.Name; manufacturer=$_.MonitorManufacturer; screen_width=$_.ScreenWidth; screen_height=$_.ScreenHeight; status=$_.Status }
})
$sensorRows = @()
foreach ($namespace in @('root/LibreHardwareMonitor','root/OpenHardwareMonitor')) {
  try {
    $sensorRows = @(Get-CimInstance -Namespace $namespace -ClassName Sensor -ErrorAction Stop | ForEach-Object {
      [ordered]@{ name=$_.Name; sensor_type=$_.SensorType; value=$_.Value; identifier=$_.Identifier; parent=$_.Parent }
    })
    if ($sensorRows.Count -gt 0) { break }
  } catch {}
}
$uptime = 0
try { $uptime = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds } catch {}
$result = [ordered]@{
  machine=[ordered]@{ manufacturer=$cs.Manufacturer; model=$cs.Model; name=$cs.Name; domain=$cs.Domain; total_physical_memory_bytes=[int64]$cs.TotalPhysicalMemory }
  cpu=$cpus
  memory=[ordered]@{ total_bytes=[int64]$cs.TotalPhysicalMemory; modules=$memoryModules }
  gpu=$gpus
  physical_disks=$physicalDisks
  volumes=$volumes
  network_adapters=$networks
  monitors=$monitors
  sensors=$sensorRows
  motherboard=[ordered]@{ manufacturer=$board.Manufacturer; product=$board.Product; serial=$board.SerialNumber }
  bios=[ordered]@{ manufacturer=$bios.Manufacturer; version=$bios.SMBIOSBIOSVersion; release_date=("$($bios.ReleaseDate)"); serial=$bios.SerialNumber }
  operating_system=[ordered]@{ caption=$os.Caption; version=$os.Version; build=$os.BuildNumber; architecture=$os.OSArchitecture; last_boot=("$($os.LastBootUpTime)"); uptime_seconds=$uptime }
}
$result | ConvertTo-Json -Depth 8 -Compress
"""

SOFTWARE_PS = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$paths = @(
 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
if ($env:BASTION_SERVICE_MODE -eq '1') {
  # A LocalSystem service must not scan SYSTEM's HKCU as if it were the logged-on user.
  $loadedSids = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match '^S-1-5-21-(\d+-){2,}\d+$' } |
    ForEach-Object { $_.PSChildName })
  foreach ($sid in $loadedSids) {
    $paths += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Uninstall"
    $paths += "Registry::HKEY_USERS\$sid\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
  }
} else {
  $paths += 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
}
$items = @(foreach ($path in $paths) {
 if (Test-Path -LiteralPath $path) {
  foreach ($key in (Get-ChildItem -LiteralPath $path -ErrorAction Stop)) {
   $item = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
   if ($item.DisplayName -and ([string]$item.DisplayName).Trim()) {
    [ordered]@{name=[string]$item.DisplayName;version=[string]$item.DisplayVersion;publisher=[string]$item.Publisher;install_date=[string]$item.InstallDate;scope=if ($path -like 'HKCU:*') {'Current user'}elseif ($path -like 'Registry::HKEY_USERS*') {'Loaded user profile'}else{'Machine'}}
   }
  }
 }
})
ConvertTo-Json -InputObject $items -Depth 4 -Compress
"""

TELEMETRY_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
$cpuPercent = if ($null -ne $cpu -and $null -ne $cpu.PercentProcessorTime) { [math]::Round([double]$cpu.PercentProcessorTime,1) } else { $null }
if ($null -eq $cpuPercent) {
  try {
    $counter = Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples 1 -ErrorAction Stop
    if ($counter.CounterSamples.Count -gt 0) { $cpuPercent = [math]::Round([double]$counter.CounterSamples[0].CookedValue,1) }
  } catch {}
}
$os = Get-CimInstance Win32_OperatingSystem
$hasMemory = $null -ne $os -and [double]$os.TotalVisibleMemorySize -gt 0
$total = if ($hasMemory) { [double]$os.TotalVisibleMemorySize * 1024 } else { $null }
$free = if ($hasMemory) { [double]$os.FreePhysicalMemory * 1024 } else { $null }
$used = if ($hasMemory) { [math]::Max(0, $total - $free) } else { $null }
$ramPct = if ($hasMemory) { [math]::Round(($used / $total) * 100, 1) } else { $null }
$cpuTemp = $null
$gpuTemp = $null
$provider = ''
$sensorStatus = 'not_installed'
foreach ($namespace in @('root/LibreHardwareMonitor','root/OpenHardwareMonitor')) {
  try {
    $sensors = @(Get-CimInstance -Namespace $namespace -ClassName Sensor -ErrorAction Stop | Where-Object { $_.SensorType -eq 'Temperature' })
    if ($sensors.Count -gt 0) {
      $provider = if ($namespace -like '*LibreHardwareMonitor*') { 'LibreHardwareMonitor' } else { 'OpenHardwareMonitor' }
      $cpuCandidates = @($sensors | Where-Object { $_.Name -match 'CPU Package|CPU Die|CPU Core|CPU CCD|CPU' })
      if ($cpuCandidates.Count -gt 0) { $cpuTemp = [math]::Round([double](($cpuCandidates | Sort-Object Value -Descending | Select-Object -First 1).Value),1) }
      $gpuCandidates = @($sensors | Where-Object { $_.Name -match 'GPU' })
      if ($gpuCandidates.Count -gt 0) { $gpuTemp = [math]::Round([double](($gpuCandidates | Sort-Object Value -Descending | Select-Object -First 1).Value),1) }
      $sensorStatus = if ($null -ne $cpuTemp) { 'available' } else { 'unavailable' }
      break
    }
  } catch {}
}
$disk = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
$gpuPercent = $null
try {
  $gpuEngines = @(Get-CimInstance -ClassName Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -ErrorAction Stop |
    Where-Object { $_.Name -match 'engtype_3D' })
  if ($gpuEngines.Count -gt 0) {
    $gpuPercent = [math]::Round([double](($gpuEngines | Measure-Object -Property UtilizationPercentage -Maximum).Maximum),1)
  }
} catch {}
$netStats = @(Get-NetAdapterStatistics -ErrorAction SilentlyContinue)
$received = [int64](($netStats | Measure-Object -Property ReceivedBytes -Sum).Sum)
$sent = [int64](($netStats | Measure-Object -Property SentBytes -Sum).Sum)
$uptime = $null
try { if ($null -ne $os -and $os.LastBootUpTime) { $uptime = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds } } catch {}
$result = [ordered]@{
 cpu_percent=$cpuPercent
 ram_percent=$ramPct
 ram_used_bytes=$used
 ram_total_bytes=$total
 cpu_temp_c=$cpuTemp
 gpu_percent=$gpuPercent
 gpu_temp_c=$gpuTemp
 disk_read_bytes_sec=if ($null -ne $disk) { [double]$disk.DiskReadBytesPersec } else { $null }
 disk_write_bytes_sec=if ($null -ne $disk) { [double]$disk.DiskWriteBytesPersec } else { $null }
 network_bytes_received=$received
 network_bytes_sent=$sent
 uptime_seconds=$uptime
 sensor_provider=$provider
 sensor_status=$sensorStatus
}
$result | ConvertTo-Json -Depth 4 -Compress
"""


def parse_lhm_metrics(body: str) -> dict[str, float | None]:
    """Parse LibreHardwareMonitor's stable Prometheus /metrics endpoint."""
    cpu_candidates: list[tuple[int, float]] = []
    gpu_candidates: list[float] = []
    number_re = re.compile(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?")
    sensor_re = re.compile(r'"?sensorName"?\s*=\s*"((?:\\.|[^"\\])*)"')

    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z_:][A-Za-z0-9_:]*)(?:\s*\{(.*?)\})?\s+([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)\s*(?:\d+)?$", line)
        if not match:
            continue
        metric, labels, raw_value = match.groups()
        metric = metric.lower()
        if not metric.endswith("_temperature_celsius"):
            continue
        try:
            value = float(raw_value)
        except (TypeError, ValueError):
            continue
        if not (-20.0 <= value <= 150.0):
            continue
        label_match = sensor_re.search(labels or "")
        sensor_name = label_match.group(1).replace('\\"', '"') if label_match else ""
        name = sensor_name.casefold()

        if metric == "lhm_cpu_temperature_celsius":
            if "package" in name:
                priority = 0
            elif any(x in name for x in ("die", "tctl", "tdie")):
                priority = 1
            elif "ccd" in name:
                priority = 2
            elif "core" in name:
                priority = 3
            else:
                priority = 4
            cpu_candidates.append((priority, value))
        elif "gpu" in metric:
            gpu_candidates.append(value)

    cpu_temp = None
    if cpu_candidates:
        best_priority = min(item[0] for item in cpu_candidates)
        cpu_temp = max(value for priority, value in cpu_candidates if priority == best_priority)
    return {
        "cpu_temp_c": cpu_temp,
        "gpu_temp_c": max(gpu_candidates) if gpu_candidates else None,
    }


def read_lhm_http_metrics(timeout: float = 1.5) -> dict[str, Any]:
    """Read local LibreHardwareMonitor HTTP metrics (used by LHM 0.9.5+)."""
    url = os.environ.get("BASTION_LHM_METRICS_URL", "http://127.0.0.1:8085/metrics").strip()
    if not url:
        return {"cpu_temp_c": None, "gpu_temp_c": None, "sensor_provider": "", "sensor_status": "web_server_unavailable"}
    request = urllib.request.Request(url, headers={"Accept": "text/plain"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(2_000_000).decode("utf-8", errors="replace")
        parsed = parse_lhm_metrics(body)
        if parsed["cpu_temp_c"] is None:
            return {
                **parsed,
                "sensor_provider": "LibreHardwareMonitor HTTP",
                "sensor_status": "cpu_sensor_unavailable",
            }
        return {
            **parsed,
            "sensor_provider": "LibreHardwareMonitor HTTP",
            "sensor_status": "available",
        }
    except urllib.error.HTTPError as exc:
        status = "auth_required" if exc.code in (401, 403) else "web_server_unavailable"
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeError):
        status = "web_server_unavailable"
    return {
        "cpu_temp_c": None,
        "gpu_temp_c": None,
        "sensor_provider": "",
        "sensor_status": status,
    }


def apply_lhm_http_fallback(sample: dict) -> dict:
    """Keep legacy WMI support, then use LHM HTTP when WMI has no CPU reading."""
    if sample.get("cpu_temp_c") is not None:
        return sample
    http_sample = read_lhm_http_metrics()
    if http_sample.get("cpu_temp_c") is not None:
        sample["cpu_temp_c"] = http_sample["cpu_temp_c"]
        if sample.get("gpu_temp_c") is None:
            sample["gpu_temp_c"] = http_sample.get("gpu_temp_c")
        sample["sensor_provider"] = http_sample["sensor_provider"]
        sample["sensor_status"] = "available"
    else:
        # Preserve any GPU reading from WMI but expose the actionable HTTP status.
        if sample.get("gpu_temp_c") is None:
            sample["gpu_temp_c"] = http_sample.get("gpu_temp_c")
        if http_sample.get("sensor_provider"):
            sample["sensor_provider"] = http_sample["sensor_provider"]
        sample["sensor_status"] = http_sample["sensor_status"]
    return sample

def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def powershell(script: str, timeout: int = 35) -> Any:
    exe = "powershell.exe"
    try:
        completed = subprocess.run(
            [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except FileNotFoundError:
        exe = "pwsh"
        completed = subprocess.run(
            [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    if completed.returncode != 0 and not completed.stdout.strip():
        raise RuntimeError((completed.stderr or f"{exe} returned {completed.returncode}").strip()[:500])
    output = completed.stdout.strip()
    if not output:
        return None
    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"PowerShell returned invalid JSON: {output[:240]}") from exc


def as_list(value: Any) -> list[dict]:
    if value is None:
        return []
    if isinstance(value, list):
        return [x for x in value if isinstance(x, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def local_ip() -> str:
    try:
        addresses = socket.gethostbyname_ex(socket.gethostname())[2]
        for address in addresses:
            if not address.startswith(("127.", "169.254.")):
                return address
    except OSError:
        pass
    return "127.0.0.1"


def api_post(server: str, path: str, payload: dict, token: str | None = None) -> dict:
    server=canonical_url(server,lan=LAN_MODE)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        server.rstrip("/") + path,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with opener(AGENT_CA).open(request, timeout=15) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"API {exc.code}: {detail[:300]}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Cannot reach BASTION server: {exc.reason}") from exc


def api_get(server: str, path: str, token: str | None = None) -> dict:
    server=canonical_url(server,lan=LAN_MODE)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(server.rstrip("/") + path, headers=headers, method="GET")
    try:
        with opener(AGENT_CA).open(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"API {exc.code}: {detail[:300]}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Cannot reach BASTION server: {exc.reason}") from exc


def show_service_session_notification(message: str) -> bool:
    """Send an acknowledged Windows message to the active console session from Session 0."""
    if os.name != "nt":
        return False
    try:
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("Kernel32", use_last_error=True)
        wtsapi32 = ctypes.WinDLL("Wtsapi32", use_last_error=True)
        kernel32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
        session_id = int(kernel32.WTSGetActiveConsoleSessionId())
        if session_id == 0xFFFFFFFF:
            print("[BASTION] No active interactive console session; message remains queued.", flush=True)
            return False
        title = "BASTION — administrator message"
        body = str(message)[:1000]
        response = wintypes.DWORD(0)
        send = wtsapi32.WTSSendMessageW
        send.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD,
            wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
        ]
        send.restype = wintypes.BOOL
        ok = send(
            wintypes.HANDLE(0), session_id, title, len(title.encode("utf-16-le")),
            body, len(body.encode("utf-16-le")), 0x40 | 0x10000, 60,
            ctypes.byref(response), True,
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        # IDTIMEOUT (32000) means the user did not acknowledge the dialog.
        if response.value == 32000:
            print("[BASTION] User did not dismiss the service message before timeout.", flush=True)
            return False
        print("[BASTION] Windows service message acknowledged in the active session.", flush=True)
        return True
    except Exception as exc:
        print(f"[BASTION] Service-session notification failed: {exc}", flush=True)
        return False


def console_username() -> str:
    """Return the active console user's name instead of the LocalSystem service identity."""
    if os.name == "nt":
        try:
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("Kernel32", use_last_error=True)
            wtsapi32 = ctypes.WinDLL("Wtsapi32", use_last_error=True)
            session_id = int(kernel32.WTSGetActiveConsoleSessionId())
            if session_id != 0xFFFFFFFF:
                buffer = ctypes.c_void_p()
                size = wintypes.DWORD(0)
                query = wtsapi32.WTSQuerySessionInformationW
                query.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
                                  ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
                query.restype = wintypes.BOOL
                if query(wintypes.HANDLE(0), session_id, 5, ctypes.byref(buffer), ctypes.byref(size)):
                    try:
                        value = ctypes.wstring_at(buffer.value)
                        if value:
                            return value[:128]
                    finally:
                        wtsapi32.WTSFreeMemory(buffer)
        except Exception:
            pass
    return "Windows service" if SERVICE_MODE else getpass.getuser()


def show_windows_notification(message: str) -> bool:
    """Display an administrator message in a user desktop or the active session from Session 0."""
    if os.name != "nt":
        return False
    if SERVICE_MODE:
        return show_service_session_notification(message)
    script = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form = New-Object System.Windows.Forms.Form
$form.Text = 'BASTION - administrator message'
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedToolWindow
$form.StartPosition = 'Manual'
$form.TopMost = $true
$form.ShowInTaskbar = $false
if (-not [System.Environment]::UserInteractive -or [System.Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) { throw 'No interactive Windows desktop session' }
$form.Size = [System.Drawing.Size]::new(520, 300)
$form.BackColor = [System.Drawing.Color]::FromArgb(34, 48, 62)
$area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$form.Location = [System.Drawing.Point]::new(($area.Right - $form.Width - 18), ($area.Bottom - $form.Height - 18))
$title = New-Object System.Windows.Forms.Label
$title.Text = 'BASTION  /  MESSAGE FROM ADMIN'
$title.ForeColor = [System.Drawing.Color]::FromArgb(151, 196, 232)
$title.Font = [System.Drawing.Font]::new('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$title.Location = New-Object System.Drawing.Point(16, 13)
$title.Size = [System.Drawing.Size]::new(470, 24)
$form.Controls.Add($title)
$body = New-Object System.Windows.Forms.TextBox
$body.Multiline = $true
$body.ReadOnly = $true
$body.ScrollBars = [System.Windows.Forms.ScrollBars]::Vertical
$body.BackColor = $form.BackColor
$body.BorderStyle = [System.Windows.Forms.BorderStyle]::None
$body.Text = [System.Environment]::GetEnvironmentVariable('BASTION_MESSAGE_TEXT')
$body.ForeColor = [System.Drawing.Color]::White
$body.Font = [System.Drawing.Font]::new('Segoe UI', 10)
$body.Location = New-Object System.Drawing.Point(16, 43)
$body.Size = [System.Drawing.Size]::new(470, 174)
$form.Controls.Add($body)
$close = New-Object System.Windows.Forms.Button
$close.Text = 'Close'
$close.Location = [System.Drawing.Point]::new(414, 226)
$close.Size = [System.Drawing.Size]::new(80, 27)
$close.Add_Click({ $form.Close() })
$form.Controls.Add($close)
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 15000
$timer.Add_Tick({ $timer.Stop(); $form.Close() })
$form.Add_Shown({ [Console]::WriteLine('BASTION_NOTIFICATION_SHOWN'); [Console]::Out.Flush(); $timer.Start() })
[void]$form.ShowDialog()
$timer.Dispose()
$form.Dispose()
"""
    env = os.environ.copy()
    env["BASTION_MESSAGE_TEXT"] = str(message)[:1000]
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-STA", "-Command", script],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=30, check=False,
        )
        if completed.returncode == 0 and "BASTION_NOTIFICATION_SHOWN" in completed.stdout.splitlines():
            print("[BASTION] Windows notification displayed.", flush=True)
            return True
        print(f"[BASTION] Notification failed (exit {completed.returncode}): {(completed.stderr or completed.stdout).strip()[:500]}", flush=True)
        return False
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[BASTION] Notification failed: {exc}", flush=True)
        return False


def receive_admin_messages(server: str, token: str) -> int:
    try:
        payload = api_get(server, "/api/v1/test-agent/messages", token)
    except RuntimeError as exc:
        print(f"[BASTION] Message inbox check failed: {exc}")
        return 0
    received = 0
    for item in payload.get("items", [])[:1]:
        message_id = item.get("id")
        body = str(item.get("body") or "")
        if not message_id or not body:
            continue
        print(f"[BASTION] ADMIN MESSAGE #{message_id} received.", flush=True)
        if not show_windows_notification(body):
            print("[BASTION] Could not open a Windows notification; message remains queued.")
            continue
        try:
            api_post(server, "/api/v1/test-agent/messages/ack", {"message_id": message_id}, token)
            print(f"[BASTION] Admin message #{message_id} acknowledged.")
            received += 1
        except RuntimeError as exc:
            print(f"[BASTION] Message #{message_id} displayed, but acknowledgement failed: {exc}")
    return received



class InboxWorker:
    """Poll messages independently of slow or failing inventory/telemetry."""
    def __init__(self, server: str):
        self.server = server
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._token = None
        self._thread = threading.Thread(target=self._run, name="bastion-inbox", daemon=True)

    def set_token(self, token: str | None) -> None:
        with self._lock:
            self._token = token

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=1)

    def _run(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                token = self._token
            if token:
                poll_messages_safely(self.server, token)
            self._stop.wait(5)


def poll_messages_safely(server: str, token: str) -> int:
    try:
        return receive_admin_messages(server, token)
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"[BASTION] Message inbox error: {exc}", flush=True)
        return 0


def load_token() -> dict | None:
    if DPAPI_MODE:
        if not TOKEN_PATH.exists():
            return None
        try:
            return dpapi_store.read_json(TOKEN_PATH)
        except Exception as exc:
            # Never silently discard an undecryptable credential and re-enroll.
            raise RuntimeError("DPAPI agent token could not be decrypted. Preserve the file and contact the administrator.") from exc
    try:
        return json.loads(TOKEN_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def save_token(data: dict) -> None:
    TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
    if DPAPI_MODE:
        dpapi_store.write_json(TOKEN_PATH, data)
        if SERVICE_MODE:
            key_path = DATA_DIR / "agent-enrollment-key.dpapi"
            try:
                key_path.unlink()
            except FileNotFoundError:
                pass
        return
    TOKEN_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def load_enrollment_key() -> str:
    if not DPAPI_MODE:
        return ENROLLMENT_KEY
    path = DATA_DIR / "agent-enrollment-key.dpapi"
    if not path.is_file():
        return ""
    return dpapi_store.read_protected(path).decode("utf-8")


def enroll(server: str, hardware: dict) -> dict:
    machine = hardware.get("machine") or {}
    os_info = hardware.get("operating_system") or {}
    bios = hardware.get("bios") or {}
    payload = {
        "enrollment_key": ENROLLMENT_KEY or getpass.getpass("One-time device key (legacy company key also accepted): ").strip(),
        "hostname": socket.gethostname(),
        "vendor": machine.get("manufacturer") or "Unknown",
        "username": console_username() if SERVICE_MODE else getpass.getuser(),
        "os_family": "Windows",
        "os_version": os_info.get("caption") or "Windows",
        "ip": local_ip(),
        "serial": bios.get("serial") or "",
        "location": "",
        "agent_type": "windows-service" if SERVICE_MODE else "local-collector",
    }
    result = api_post(server, "/api/v1/test-agent/enroll", payload)
    token_data = {"token": result["token"], "device_id": result["device_id"], "hostname": payload["hostname"]}
    save_token(token_data)
    return token_data


def send_inventory(server: str, token: str, items: list[dict]) -> None:
    result = api_post(server, "/api/v1/test-agent/inventory", {"items": items}, token)
    print(f"[BASTION] Software inventory sent: {result.get('accepted', 0)} packages")


def send_hardware(server: str, token: str, hardware: dict) -> None:
    result = api_post(server, "/api/v1/test-agent/hardware", {"hardware": hardware}, token)
    print(f"[BASTION] Hardware inventory updated: {result.get('updated_at', 'OK')}")


def send_sample(server: str, token: str, sample: dict, previous_network: dict | None) -> dict:
    received = int(sample.get("network_bytes_received") or 0)
    sent = int(sample.get("network_bytes_sent") or 0)
    network_in = network_out = None
    if previous_network:
        elapsed = max(0.1, time.time() - previous_network["time"])
        network_in = max(0, received - previous_network["received"]) / elapsed
        network_out = max(0, sent - previous_network["sent"]) / elapsed

    sensor_status = sample.get("sensor_status") or "unknown"
    if sensor_status not in SENSOR_STATUSES:
        print(f"[BASTION] Unknown sensor status: {sensor_status!r}; using unknown.")
        sensor_status = "unknown"

    telemetry = {
        "cpu_percent": sample.get("cpu_percent"),
        "ram_percent": sample.get("ram_percent"),
        "ram_used_bytes": sample.get("ram_used_bytes"),
        "ram_total_bytes": sample.get("ram_total_bytes"),
        "cpu_temp_c": sample.get("cpu_temp_c"),
        "gpu_percent": sample.get("gpu_percent"),
        "gpu_temp_c": sample.get("gpu_temp_c"),
        "disk_read_bytes_sec": sample.get("disk_read_bytes_sec"),
        "disk_write_bytes_sec": sample.get("disk_write_bytes_sec"),
        "network_in_bytes_sec": network_in,
        "network_out_bytes_sec": network_out,
        "uptime_seconds": sample.get("uptime_seconds"),
        "sensor_provider": sample.get("sensor_provider") or "",
        "sensor_status": sensor_status,
    }
    heartbeat = {"ip": local_ip(), "agent_version": AGENT_VERSION, "agent_mode": "service" if SERVICE_MODE else "interactive"}
    for key in ("cpu_percent", "ram_percent"):
        value = sample.get(key)
        if value is not None:
            heartbeat["cpu" if key == "cpu_percent" else "ram"] = max(0, min(100, int(round(float(value)))))
    api_post(server, "/api/v1/test-agent/heartbeat", heartbeat, token)
    api_post(server, "/api/v1/test-agent/telemetry", telemetry, token)
    cpu_display = sample.get("cpu_percent") if sample.get("cpu_percent") is not None else "N/A"
    ram_display = sample.get("ram_percent") if sample.get("ram_percent") is not None else "N/A"
    print(
        "[BASTION] Telemetry: "
        f"CPU {cpu_display}% | RAM {ram_display}% | "
        f"CPU temp {sample.get('cpu_temp_c') if sample.get('cpu_temp_c') is not None else 'N/A'}°C | sensor: {sensor_status}"
    )
    return {"time": time.time(), "received": received, "sent": sent}


def collect_packages() -> list[dict]:
    raw = powershell(SOFTWARE_PS, timeout=60)
    if not isinstance(raw, list) or any(not isinstance(item,dict) for item in raw):
        raise RuntimeError("Software scan did not return a complete JSON array; previous inventory preserved.")
    unique = {}
    for item in raw:
        name = str(item.get("name") or "").strip()[:180]
        if not name: continue
        version = str(item.get("version") or "")[:100]
        publisher = str(item.get("publisher") or "Unknown")[:160]
        key = (name.casefold(), version, publisher.casefold())
        scope = str(item.get("scope") or "").strip()[:40]
        if key not in unique:
            unique[key] = {"name":name,"version":version,"publisher":publisher,"risk":"low","install_date":str(item.get("install_date") or "")[:20],"scope":scope}
        elif scope and scope not in unique[key]["scope"]:
            unique[key]["scope"] = (unique[key]["scope"] + ", " + scope).strip(", ")[:40]
    if len(unique)>2000:
        raise RuntimeError("Software scan exceeds 2000 records; previous inventory preserved rather than truncated.")
    return list(unique.values())


def collect_once(server: str, token_data: dict | None, send_static: bool = True) -> tuple[dict, dict | None]:
    hardware = powershell(HARDWARE_PS, timeout=45) or {}
    if not isinstance(hardware, dict): hardware = {}
    if send_static:
        if token_data is None: token_data = enroll(server, hardware)
        send_hardware(server, token_data["token"], hardware)
        send_inventory(server, token_data["token"], collect_packages())
    sample = powershell(TELEMETRY_PS, timeout=25) or {}
    return token_data or {}, apply_lhm_http_fallback(sample if isinstance(sample, dict) else {})


def main() -> int:
    global AGENT_CA, LAN_MODE, TOKEN_PATH, DATA_DIR, DPAPI_MODE, SERVICE_MODE, ENROLLMENT_KEY
    parser = argparse.ArgumentParser(description="BASTION Windows endpoint collector.")
    parser.add_argument("--server", default="http://127.0.0.1:8765", help="BASTION server base URL")
    parser.add_argument("--lan", action="store_true", help="Use provisioned, verified LAN TLS connection")
    parser.add_argument("--interval", type=int, default=10, help="telemetry interval in seconds")
    parser.add_argument("--once", action="store_true", help="collect and send one sample, then exit")
    parser.add_argument("--refresh-inventory", action="store_true", help="resend hardware and software inventory on startup")
    parser.add_argument("--test-notification", action="store_true", help="show a local test notification without connecting to the server")
    parser.add_argument("--service-worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if os.name != "nt":
        print("[BASTION] This collector currently supports Windows only.")
        return 2

    if args.test_notification:
        return 0 if show_windows_notification("BASTION: local notification test.") else 1

    try:
        SERVICE_MODE = bool(args.service_worker)
        DPAPI_MODE = bool(args.service_worker) or DPAPI_MODE
        if SERVICE_MODE:
            DATA_DIR = Path(os.environ.get("BASTION_DATA_DIR", str(Path(os.environ.get("PROGRAMDATA", r"C:\\ProgramData")) / "BASTION")))
            TOKEN_PATH = DATA_DIR / "agent-token.dpapi"
            ENROLLMENT_KEY = load_enrollment_key()
        LAN_MODE=args.lan
        if LAN_MODE:
            args.server,ca_file,ca_hash=read_agent_config(ROOT)
            AGENT_CA=tls_context(ca_file)
            identity=hashlib.sha256((args.server+'|'+ca_hash).encode()).hexdigest()[:24]
            if SERVICE_MODE:
                TOKEN_PATH=DATA_DIR/'agent-token.dpapi'
            else:
                TOKEN_PATH=ROOT/'data'/f'lan-agent-{identity}.json'
            health=api_get(args.server,'/api/v1/health')
            if health.get('product')!='BASTION' or health.get('mode')!='lan-agent-tls': raise ValueError('Expected BASTION LAN listener.')
        else:
            args.server=canonical_url(args.server)
        if SERVICE_MODE and not TOKEN_PATH.exists() and not ENROLLMENT_KEY:
            raise ValueError("No DPAPI agent token or one-time enrollment key. Run INSTALL-BASTION-SERVICE.bat.")
    except (OSError,ValueError,KeyError,RuntimeError) as exc:
        print(f'[BASTION] Connection configuration failed: {exc}');return 2
    token_data = load_token()
    if SERVICE_MODE and token_data:
        # A crash between token persistence and one-time-key deletion must not
        # leave the already-redeemed enrollment secret on disk indefinitely.
        try:
            (DATA_DIR / "agent-enrollment-key.dpapi").unlink()
        except FileNotFoundError:
            pass
    inbox = None if args.once else InboxWorker(args.server)
    if inbox:
        inbox.set_token(token_data["token"] if token_data else None)
        inbox.start()
        print("[BASTION] Independent message inbox started (5s polling).", flush=True)
    previous_network = None
    refresh_static = args.refresh_inventory or token_data is None
    next_security = 0.0
    next_scan = 0.0 if (not args.once or refresh_static) else float("inf")
    print(f"BASTION local collector {AGENT_VERSION} · Windows")
    print(f"Server: {args.server}")
    print(f"Interval: {args.interval}s")
    print(f"Administrator: {'yes' if is_admin() else 'no'}")
    try:
        while True:
            try:
                if refresh_static or token_data is None:
                    hardware = powershell(HARDWARE_PS, timeout=45) or {}
                    if not isinstance(hardware, dict):
                        hardware = {}
                    if token_data is None:
                        token_data = enroll(args.server, hardware)
                        if inbox:
                            inbox.set_token(token_data["token"])
                    send_hardware(args.server, token_data["token"], hardware)
                    refresh_static = False
                    next_scan = 0.0
                if time.monotonic() >= next_scan:
                    try:
                        packages = collect_packages()
                        send_inventory(args.server, token_data["token"], packages)
                        next_scan = time.monotonic() + 900
                    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
                        if str(exc).startswith("API 401:"): raise
                        print(f"[BASTION] Software scan failed; will retry: {exc}")
                        next_scan = time.monotonic() + 60

                if time.monotonic() >= next_security:
                    try:
                        controls=collect_security()
                        api_post(args.server,'/api/v1/test-agent/security',{'controls':controls},token_data['token'])
                        print(f"[BASTION] Security posture sent: {sum(v is not None for v in controls.values())}/{len(controls)} known controls.")
                        next_security=time.monotonic()+300
                    except (RuntimeError,OSError,ValueError,subprocess.SubprocessError) as exc:
                        if str(exc).startswith('API 401:'): raise
                        print(f'[BASTION] Security collection failed: {exc}')
                        next_security=time.monotonic()+60
                sample = powershell(TELEMETRY_PS, timeout=25) or {}
                if not isinstance(sample, dict):
                    sample = {}
                sample = apply_lhm_http_fallback(sample)
                previous_network = send_sample(args.server, token_data["token"], sample, previous_network)
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
                message = str(exc)
                if message.startswith("API 401:") and token_data:
                    if LAN_MODE:
                        print("[BASTION] LAN token rejected. Contact your company owner; automatic re-enrollment is disabled.");return 2
                    print("[BASTION] Agent token rejected; enrolling again.")
                    token_data = None
                    if inbox:
                        inbox.set_token(None)
                    refresh_static = True
                    next_security = 0.0
                else:
                    print(f"[BASTION] Collection/send error: {message}")
            if args.once:
                if token_data:
                    poll_messages_safely(args.server, token_data["token"])
                return 0
            time.sleep(max(5, args.interval))
    except KeyboardInterrupt:
        print("\n[BASTION] Collector stopped.")
        return 0
    finally:
        if inbox:
            inbox.close()


if __name__ == "__main__":
    raise SystemExit(main())
