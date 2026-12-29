$env:PYTHONUTF8="1"
python -B try/patch.py
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch2\sch.exe ./cmd/sch
"built: $LASTEXITCODE"
go test ./internal/safefs 2>&1 | Select-Object -Last 5
python -B try/try.py
