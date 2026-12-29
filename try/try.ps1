go vet ./...
go test ./internal/sys ./internal/safefs ./internal/probe ./internal/verify 2>&1
"exit $LASTEXITCODE"
python -B tests/windows/roundtrip.py C:\sch\sch.exe
"exit roundtrip $LASTEXITCODE"
./tests/windows/as-user.ps1 C:\sch\sch.exe
"exit as-user $LASTEXITCODE"
