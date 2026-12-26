@echo off
setlocal
cd /d "%~dp0\.."
python -m pip install -r backend\requirements.txt
if errorlevel 1 exit /b 1
where npm >nul 2>nul
if errorlevel 1 (
  echo Node.js and npm are required to build the frontend.
  exit /b 1
)
pushd frontend
call npm install
if errorlevel 1 (popd & exit /b 1)
call npm run build
if errorlevel 1 (popd & exit /b 1)
popd
python scripts\seed_admin.py
if errorlevel 1 exit /b 1
set "PYTHONPATH=%CD%"
python scripts\run_server.py
