$env:PYTHONUTF8="1"
python -B try/patch.py
$env:CGO_ENABLED = '0'
go build -trimpath -o C:\sch\sch2.exe ./cmd/sch
"built: $LASTEXITCODE"
go test ./internal/safefs ./internal/sys 2>&1 | Select-Object -Last 15
python -B try/try.py
