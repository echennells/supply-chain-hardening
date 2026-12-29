python -B try/change.py
git diff --stat
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch-changed\sch.exe ./cmd/sch
python -B try/six.py C:\sch-changed\sch.exe C:\sch\sch.exe
go test -count=1 ./internal/trust ./internal/sys ./internal/probe 2>&1 | Select-Object -Last 8
