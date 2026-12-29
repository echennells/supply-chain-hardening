Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
go test -count=1 ./internal/probe ./internal/verify 2>&1 | Select-Object -Last 5
python -B tests/windows/sessions.py C:\sch\sch.exe elsewhere
