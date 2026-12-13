@echo off
setlocal
cd /d "%~dp0"
echo BASTION FULL DATA BACKUP
echo Stop the BASTION server and all agents before continuing.
echo The archive contains company databases, agent credentials and TLS private keys.
echo Keep it in a protected location; this backup is not encrypted.
echo.
choice /C YN /M "Create backup now"
if errorlevel 2 goto cancelled
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 maintenance.py backup
) else (
    python maintenance.py backup
)
if errorlevel 1 echo Backup failed. Review the error above.
echo.
pause
goto finished
:cancelled
echo Backup cancelled.
:finished
endlocal
