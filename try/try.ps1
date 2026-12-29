Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
go test -count=1 ./internal/sys ./internal/trust ./internal/safefs 2>&1 | Select-Object -Last 15
python -B tests/windows/roundtrip.py C:\sch\sch.exe
python -B tests/windows/places.py C:\sch\sch.exe
./tests/windows/as-user.ps1 C:\sch\sch.exe
