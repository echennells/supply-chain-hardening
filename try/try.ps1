$env:CGO_ENABLED = '0'; $env:GOOS = 'linux'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch ./cmd/sch
$env:GOOS = ''
New-Item -ItemType Directory -Force C:\schwsl | Out-Null; Copy-Item C:\sch\sch C:\schwsl\sch
foreach ($f in 'try/diag.sh', 'tests/windows/wsl.sh') { (Get-Content -Raw $f) -replace "`r", '' | Set-Content -NoNewline "C:\schwsl\$(Split-Path -Leaf $f)" }
./try/ctl.ps1 C:\schwsl /mnt/c/schwsl 'sch', 'none', 'copy', 'preflight', 'home'
