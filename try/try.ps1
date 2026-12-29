Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
go test -timeout 17m -run '^Test[A-L]' -v ./internal/verify > $env:RUNNER_TEMP\v.txt 2>&1
"exit $LASTEXITCODE"
Get-Content $env:RUNNER_TEMP\v.txt | Select-String '^(ok|FAIL|--- FAIL|panic)' | Select-Object -First 40
"slow:"
Get-Content $env:RUNNER_TEMP\v.txt | Select-String '^--- \w+: .*\((\d+\.\d+)s\)' | Sort-Object { -[double]$_.Matches[0].Groups[1].Value } | Select-Object -First 12
"tests: " + (Get-Content $env:RUNNER_TEMP\v.txt | Select-String '^--- ').Count
Get-Content $env:RUNNER_TEMP\v.txt | Select-Object -Last 5
