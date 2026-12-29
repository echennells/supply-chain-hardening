$ErrorActionPreference = 'Continue'
git -c core.autocrlf=false apply -R -p1 try/earlier.patch
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-earlier' -o C:\earlier\sch.exe ./cmd/sch
"build: $LASTEXITCODE"
git -c core.autocrlf=false apply -p1 try/earlier.patch
choco install -y --no-progress volta fnm nvm composer 2>&1 | Select-Object -Last 12
Invoke-WebRequest -UseBasicParsing get.scoop.sh -OutFile $env:TEMP\scoop.ps1
& $env:TEMP\scoop.ps1 -RunAsAdmin 2>&1 | Select-Object -Last 4
python -B try\managers.py
