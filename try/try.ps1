Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
go vet ./...
"vet exit $LASTEXITCODE"
go test ./cmd/sch ./internal/sys ./internal/probe ./internal/trust ./internal/safefs ./internal/root 2>&1 | Select-Object -Last 60
"exit $LASTEXITCODE"
go test -timeout 15m ./internal/verify 2>&1 | Select-Object -Last 60
"exit $LASTEXITCODE"
