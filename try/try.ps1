Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
powershell -NoProfile -ExecutionPolicy Bypass -File try\apply1.ps1; powershell -NoProfile -ExecutionPolicy Bypass -File try\npm1.ps1
