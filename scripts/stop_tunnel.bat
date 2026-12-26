@echo off
setlocal
cd /d "%~dp0.."
py -3 -m backend.app.services.tunnel_manager stop
