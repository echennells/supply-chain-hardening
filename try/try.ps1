$env:PYTHONUTF8="1"
python -B try/patch.py
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
"built: $LASTEXITCODE"
go test ./internal/safefs ./internal/sys ./internal/trust 2>&1 | Select-Object -Last 8
python -B try/drives.py
python -B try/lists.py
exit 0
