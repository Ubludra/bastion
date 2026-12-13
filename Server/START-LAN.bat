@echo off
setlocal
cd /d "%~dp0"
if exist "data\bastion.sqlite3" (
    where py >nul 2>nul
    if errorlevel 1 (python maintenance.py check --lan) else (py -3 maintenance.py check --lan)
    if errorlevel 1 goto data_error
)
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 server.py --lan
) else (
    python server.py --lan
)
echo.
goto finished
:data_error
echo.
echo BASTION data integrity check failed. Do not start the LAN server until it is repaired or restored.
:finished
pause
endlocal
