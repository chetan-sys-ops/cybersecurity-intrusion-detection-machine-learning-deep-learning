@echo off
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0launch_agent.ps1" -Cleanup
if errorlevel 1 pause
