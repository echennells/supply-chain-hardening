$ErrorActionPreference = 'Continue'
python -B try\change.py
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-changed' -o C:\changed\sch.exe ./cmd/sch
"build: $LASTEXITCODE"
python -B tests/windows/sessions.py C:\changed\sch.exe elsewhere
