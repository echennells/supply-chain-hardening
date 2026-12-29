Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
python -B try/weak.py delete-by-path
go vet ./internal/safefs ./internal/sys ./cmd/sch; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\weak.exe ./cmd/sch
"build exit $LASTEXITCODE"
python -B tests/windows/attack.py C:\sch\weak.exe swaps-3
"exit $LASTEXITCODE"
