@echo off
sc.exe query BASTIONAgent
echo.
echo Recent service log:
if exist "%ProgramData%\BASTION\agent-service.log" (
  powershell.exe -NoProfile -Command "Get-Content -Tail 35 -LiteralPath '%ProgramData%\BASTION\agent-service.log'"
) else (
  echo No service log found yet.
)
pause
