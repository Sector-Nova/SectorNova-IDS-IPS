@echo off
setlocal
cd /d "%~dp0.."
where ngrok >nul 2>&1
if errorlevel 1 (
  echo Install ngrok, configure its authtoken, and add it to PATH.
  exit /b 1
)
py -3 -m backend.app.services.tunnel_manager ngrok
