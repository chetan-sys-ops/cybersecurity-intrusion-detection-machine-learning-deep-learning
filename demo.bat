@echo off
cd /d "%~dp0"
.venv\Scripts\python.exe experiment.py --demo --models rf svm --output outputs/demo
pause
