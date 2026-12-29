$ErrorActionPreference = 'Continue'
$env:CGO_ENABLED = '0'
Copy-Item -Recurse . C:\basetree
Copy-Item -Recurse -Force try\base\* C:\basetree\
Push-Location C:\basetree; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\schbase\sch.exe ./cmd/sch; Pop-Location
Get-ChildItem C:\sch, C:\schbase | Format-Table Name, Length
python -B try/t6.py
go test ./internal/sys ./internal/trust ./internal/safefs ./internal/probe ./internal/verify 2>&1 | Select-Object -Last 25
python -B tests/windows/sessions.py C:\sch\sch.exe elsewhere | Select-String 'FAILED|failed' -Context 0,3
