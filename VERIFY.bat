@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 goto python
py -3 Tools\verify_release.py
goto done
:python
python Tools\verify_release.py
:done
set "rc=%errorlevel%"
pause
exit /b %rc%
