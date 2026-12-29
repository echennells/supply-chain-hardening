go test ./internal/winvars -v 2>&1 | Select-Object -Last 20
go test ./internal/render ./internal/verify ./internal/root 2>&1 | Select-Object -Last 40
python -B tests/windows/roundtrip.py C:\sch\sch.exe
"exit $LASTEXITCODE"
./tests/windows/as-user.ps1 C:\sch\sch.exe
"exit $LASTEXITCODE"
