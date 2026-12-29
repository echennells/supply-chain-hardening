$env:PYTHONUTF8 = '1'
python -B tests/windows/sessions.py C:\sch\sch.exe shells
"RESULT sessions shells: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
