Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
python -B tests/windows/places.py C:\sch\sch.exe; python -B tests/windows/sessions.py C:\sch\sch.exe shells
