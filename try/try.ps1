$env:PYTHONUTF8 = '1'
python -B tests/windows/sessions.py C:\sch\sch.exe projects
"RESULT sessions projects: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
