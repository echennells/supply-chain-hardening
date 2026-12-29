$ErrorActionPreference = 'Continue'
$env:CGO_ENABLED = '0'
Copy-Item -Recurse . C:\basetree
Copy-Item -Recurse -Force try\base\* C:\basetree\
Push-Location C:\basetree; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\schbase\sch.exe ./cmd/sch; Pop-Location
Get-ChildItem C:\sch, C:\schbase | Format-Table Name, Length
python -B try/t4.py
