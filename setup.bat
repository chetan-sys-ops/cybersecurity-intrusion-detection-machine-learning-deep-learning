@echo off
cd /d "%~dp0"
if exist .venv\Scripts\python.exe goto install
where py >nul 2>nul
if errorlevel 1 (
  echo Install Python 3.12 from python.org, then run setup.bat again.
  pause
  exit /b 1
)
py -3.12 -m venv .venv
if errorlevel 1 exit /b 1
:install
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 exit /b 1
echo Setup complete. Run demo.bat, then dashboard.bat.
pause
