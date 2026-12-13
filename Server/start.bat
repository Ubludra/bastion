@echo off
setlocal
cd /d "%~dp0"
if not defined BASTION_HOST set BASTION_HOST=127.0.0.1
if not defined BASTION_PORT set BASTION_PORT=8765
if exist "data\bastion.sqlite3" (
    where py >nul 2>nul
    if errorlevel 1 (python maintenance.py check) else (py -3 maintenance.py check)
    if errorlevel 1 goto data_error
)
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 server.py
) else (
    python server.py
)
if errorlevel 1 (
    echo.
    echo BASTION could not start. Check whether Python 3 is installed and port 8765 is free.
    pause
)
goto finished
:data_error
echo.
echo BASTION data integrity check failed. Do not start the server until it is repaired or restored.
pause
:finished
endlocal
