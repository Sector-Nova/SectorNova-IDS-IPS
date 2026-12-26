@echo off
setlocal
net session >nul 2>&1
if errorlevel 1 (
  echo Run this script as Administrator to add the dashboard firewall rule.
  exit /b 1
)
set "ALLOW_FROM=any"
:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--allow-from" (
  if "%~2"=="" (
    echo Usage: %~nx0 [--allow-from CIDR^|any]
    exit /b 2
  )
  set "ALLOW_FROM=%~2"
  shift
  shift
  goto parse_args
)
echo Usage: %~nx0 [--allow-from CIDR^|any]
exit /b 2
:args_done
netsh advfirewall firewall add rule name="SectorNova Dashboard" dir=in action=allow protocol=TCP localport=8000 profile=domain,private,public localip=any remoteip=%ALLOW_FROM%
if errorlevel 1 exit /b 1
echo Firewall rule added for TCP port 8000 from %ALLOW_FROM% on all profiles and interfaces.
echo Remove or narrow this rule when remote access is no longer needed.
