@echo off
setlocal
cd /d "%~dp0"
if not defined BASTION_URL set BASTION_URL=http://127.0.0.1:8765
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 agent_simulator.py --once --finding
) else (
    python agent_simulator.py --once --finding
)
echo.
pause
endlocal
