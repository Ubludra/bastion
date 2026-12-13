@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 network_setup.py server
) else (
    python network_setup.py server
)
echo.
pause
endlocal
