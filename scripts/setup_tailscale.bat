@echo off
setlocal
where tailscale >nul 2>&1
if errorlevel 1 (
  echo Install Tailscale from https://tailscale.com/download first.
  exit /b 1
)
tailscale up %*
if errorlevel 1 exit /b 1
set "TAILSCALE_IP="
for /f "usebackq delims=" %%I in (`tailscale ip -4`) do if not defined TAILSCALE_IP set "TAILSCALE_IP=%%I"
if not defined TAILSCALE_IP (
  echo Tailscale connected but did not report an IPv4 address.
  exit /b 1
)
echo Tailscale IPv4: %TAILSCALE_IP%
py -3 -c "import json,subprocess; d=json.loads(subprocess.check_output(['tailscale','status','--json'],text=True)); print('MagicDNS: '+(d.get('Self',{}).get('DNSName') or '').rstrip('.'))"
echo Open the Academy at http://%TAILSCALE_IP%:8000/
