$env:PYTHONUTF8 = '1'
$python = (Get-Command python).Source
& $python -B "$PSScriptRoot\last_sessions.py" C:\sch\sch.exe
"exit $LASTEXITCODE"
