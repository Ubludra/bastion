@echo off
setlocal
cd /d "%~dp0"
set /p ARCHIVE=Full path to BASTION backup ZIP (without quotes): 
if "%ARCHIVE%"=="" goto cancelled
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 maintenance.py verify "%ARCHIVE%"
) else (
    python maintenance.py verify "%ARCHIVE%"
)
echo.
pause
goto finished
:cancelled
echo Verification cancelled.
pause
:finished
endlocal
