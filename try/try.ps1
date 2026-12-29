$ErrorActionPreference = 'Continue'
Copy-Item try\starters_test.go internal\probe\zz_starters_test.go
git -c core.autocrlf=false apply -R -p1 try/earlier.patch
"patch: $LASTEXITCODE"
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-earlier' -o C:\sch\earlier.exe ./cmd/sch
"build: $LASTEXITCODE"
git -c core.autocrlf=false apply -p1 try/earlier.patch
"patch: $LASTEXITCODE"
git status --short | Select-Object -First 5
python -B try\starters.py
