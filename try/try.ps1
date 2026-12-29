Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
foreach ($d in "C:\earlier","C:\changed") { New-Item -ItemType Directory $d | Out-Null; Copy-Item C:\sch\sch.exe $d }; python -B try\letters.py; python -B try\prefix.py
