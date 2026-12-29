Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
go test -timeout 18m ./internal/trust ./internal/plan ./internal/sys ./internal/safefs ./cmd/sch 2>&1 | Select-String -Pattern "^ok|FAIL|_test.go"
