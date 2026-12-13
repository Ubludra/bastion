@echo off
setlocal
cd /d "%~dp0"
echo BASTION DATA RESTORE
echo Stop the BASTION server and every endpoint agent before continuing.
echo The current data folder will be retained as data.pre-restore-*
echo.
set /p ARCHIVE=Full path to verified backup ZIP (without quotes): 
if "%ARCHIVE%"=="" goto cancelled
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 maintenance.py restore "%ARCHIVE%"
) else (
    python maintenance.py restore "%ARCHIVE%"
)
if errorlevel 1 echo Restore failed. The current data folder should remain unchanged.
echo.
pause
goto finished
:cancelled
echo Restore cancelled.
pause
:finished
endlocal
