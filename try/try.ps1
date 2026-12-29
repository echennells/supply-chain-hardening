python -B try/weak2.py nomarker
go vet ./internal/safefs ./internal/sys ./cmd/sch
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\weak.exe ./cmd/sch
"build exit $LASTEXITCODE"
python -B tests/windows/attack.py C:\sch\weak.exe interrupts-1
"exit $LASTEXITCODE"
