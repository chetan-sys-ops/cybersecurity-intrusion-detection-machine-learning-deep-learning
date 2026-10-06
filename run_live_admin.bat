@echo off
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0launch_agent.ps1"
echo.
echo The agent runs in the background; this window can be closed.
echo Refresh Sentinel's Live monitor page, select your network interface,
echo and click Start packet capture. Launching the agent alone does not capture.
echo If it remains offline, check runtime\agent.log.
pause
