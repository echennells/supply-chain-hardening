$env:PYTHONUTF8 = '1'
python -B tests/windows/sessions.py C:\sch\sch.exe pythons
"RESULT sessions pythons: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
