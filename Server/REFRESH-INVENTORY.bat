@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 local_agent.py --refresh-inventory --once
) else (
    python local_agent.py --refresh-inventory --once
)
echo.
pause
endlocal
