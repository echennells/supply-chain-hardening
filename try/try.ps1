$env:PYTHONUTF8 = '1'
./tests/windows/store.ps1 C:\sch\sch.exe
"RESULT store: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
