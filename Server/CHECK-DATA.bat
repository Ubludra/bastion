@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 maintenance.py check
) else (
    python maintenance.py check
)
echo.
pause
endlocal
