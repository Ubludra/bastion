@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 local_agent.py --test-notification
) else (
    python local_agent.py --test-notification
)
echo.
pause
endlocal
