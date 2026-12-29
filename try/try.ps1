$ErrorActionPreference = 'Continue'
git -c core.autocrlf=false apply -R -p1 try/earlier.patch
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-earlier' -o C:\earlier\sch.exe ./cmd/sch
"build: $LASTEXITCODE"
git -c core.autocrlf=false apply -p1 try/earlier.patch
python -B try\change.py
go build -trimpath -ldflags '-X main.version=v3-changed' -o C:\changed\sch.exe ./cmd/sch
"build: $LASTEXITCODE"
python -B try\letters.py
