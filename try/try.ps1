Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
go test ./internal/trust 2>&1 | Select-String -Pattern "^ok|FAIL|_test.go"
python -B tests/windows/drives.py C:\sch\sch.exe homes
