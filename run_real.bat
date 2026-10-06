@echo off
cd /d "%~dp0"
.venv\Scripts\python.exe experiment.py --csv data\CICIDS2017_real_subset.csv --label label --holdout Bot --models rf svm xgb cnn lstm gru --novelty both --log-numeric --shap-records 3 --epochs 20 --dataset CICIDS2017 --provenance data\CICIDS2017_provenance.json --output outputs\cicids2017_real
if errorlevel 1 goto failed
.venv\Scripts\python.exe experiment.py --csv data\CSE-CIC-IDS2018_real_subset.csv --label label --holdout Bot --models rf svm xgb cnn lstm gru --novelty both --log-numeric --shap-records 3 --epochs 20 --dataset CSE-CIC-IDS2018 --provenance data\CSE-CIC-IDS2018_provenance.json --output outputs\cse_cic_ids2018_real
if errorlevel 1 goto failed
.venv\Scripts\python.exe summarize_real.py
pause
exit /b 0
:failed
echo Experiment failed. See the terminal output above.
pause
exit /b 1
