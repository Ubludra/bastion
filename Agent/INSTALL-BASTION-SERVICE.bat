@echo off
setlocal
cd /d "%~dp0"
net session >nul 2>&1
if not "%errorlevel%"=="0" (
  echo Requesting Administrator privileges...
  powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
where py >nul 2>nul
if errorlevel 1 (
  echo Python launcher was not found. Install Python 3.10+ for all users.
  pause
  exit /b 2
)
py -3 -m pip install -r requirements-service.txt
if errorlevel 1 (
  echo Could not install pywin32. Check Python and pip, then retry.
  pause
  exit /b 1
)
py -3 service_setup.py install
pause
endlocal
