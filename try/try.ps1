Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
Copy-Item try\starters_test.py internal\probe\zz_starters_test.go; Copy-Item C:\sch\sch.exe C:\sch\earlier.exe; python -B try\order.py; python -B try\far.py; python -B try\starters.py
