@echo off
setlocal
cd /d "%~dp0"
:menu
cls
echo ======================================================
echo   BASTION 0.13.0 - Team Development Release
echo ======================================================
echo.
echo   SERVER
echo   1. Start local server
echo   2. Start LAN server (requires TLS configuration)
echo   3. Configure LAN TLS (requires cryptography)
echo.
echo   AGENT
echo   4. Configure agent connection
echo   5. Run interactive LAN collector
echo.
echo   MAINTENANCE
echo   6. Run server tests
echo   7. Verify release files
echo   0. Exit
echo.
choice /c 12345670 /n /m "Select action: "
if errorlevel 8 exit /b 0
if errorlevel 7 goto verify
if errorlevel 6 goto tests
if errorlevel 5 goto collector
if errorlevel 4 goto agentsetup
if errorlevel 3 goto tls
if errorlevel 2 goto lan
if errorlevel 1 goto local
goto menu
:local
call "%~dp0Server\start.bat"
goto menu
:lan
call "%~dp0Server\START-LAN.bat"
goto menu
:tls
call "%~dp0Server\SETUP-LAN-SERVER.bat"
goto menu
:agentsetup
call "%~dp0Agent\SETUP-LAN-AGENT.bat"
goto menu
:collector
call "%~dp0Agent\COLLECT-LAN-PC.bat"
goto menu
:tests
call "%~dp0Server\RUN-TESTS.bat"
goto menu
:verify
call "%~dp0VERIFY.bat"
goto menu
