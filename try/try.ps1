python -B try/weak.py 1
go vet ./internal/trust ./internal/sys
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\weak.exe ./cmd/sch
python -B tests/windows/attack.py C:\sch\weak.exe swaps-1
"exit $LASTEXITCODE"
