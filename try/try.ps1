$env:PYTHONUTF8 = '1'
python -B tests/windows/roundtrip.py C:\sch\sch.exe
"RESULT roundtrip: exit $LASTEXITCODE"
./tests/windows/as-user.ps1 C:\sch\sch.exe
"RESULT as-user: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
