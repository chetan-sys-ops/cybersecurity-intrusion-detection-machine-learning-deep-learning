param([switch]$Cleanup)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'
$agent = Join-Path $projectRoot 'live_agent.py'
if (-not (Test-Path -LiteralPath $python)) { throw 'Run setup.bat before starting the Windows agent.' }
if (-not $Cleanup) {
    $probe = @'
import json, sqlite3, sys, time
from pathlib import Path
try:
    db = Path(sys.argv[1]) / 'runtime' / 'sentinel.sqlite3'
    with sqlite3.connect(db.as_uri() + '?mode=ro', uri=True) as connection:
        row = connection.execute("SELECT value FROM settings WHERE key='agent'").fetchone()
    state = json.loads(row[0]) if row else {}
    online = state.get('status') == 'ready' and time.time() - state.get('at', 0) < 10
except Exception:
    online = False
sys.exit(0 if online else 1)
'@
    & $python -c $probe $projectRoot
    if ($LASTEXITCODE -eq 0) {
        Write-Host 'Sentinel agent is already connected and running in the background.'
        Write-Host 'No additional administrator process is needed.'
        exit 0
    }
}
$taskArguments = '"' + $agent + '"'
if ($Cleanup) { $taskArguments += ' --cleanup' }
Start-Process -FilePath $python -ArgumentList $taskArguments -WorkingDirectory $projectRoot -Verb RunAs -WindowStyle Hidden
if (-not $Cleanup) {
    Write-Host 'Administrator agent launched in the background.'
    Write-Host 'Refresh the Live monitor page to see its connection and capture controls.'
}
