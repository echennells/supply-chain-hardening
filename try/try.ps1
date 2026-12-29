$env:CGO_ENABLED = '0'; $env:GOOS = 'linux'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch ./cmd/sch
$env:GOOS = ''
./tests/windows/wsl.ps1 C:\sch\sch.exe C:\sch\sch
"exit $LASTEXITCODE"
