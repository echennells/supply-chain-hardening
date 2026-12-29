Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
foreach ($p in 'cmd/sch', 'internal/sys', 'internal/probe', 'internal/trust', 'internal/safefs', 'internal/root') { go test -timeout 5m "./$p" 2>&1 | Select-Object -Last 40 }
"last exit $LASTEXITCODE"
go vet ./...
"vet exit $LASTEXITCODE"
