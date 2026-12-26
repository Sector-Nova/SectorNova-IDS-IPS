@echo off
setlocal
cd /d "%~dp0.."
where cloudflared >nul 2>&1
if errorlevel 1 (
  echo Install cloudflared and add it to PATH.
  exit /b 1
)
py -3 -m backend.app.services.tunnel_manager cloudflare
