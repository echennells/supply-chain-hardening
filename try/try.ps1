$env:CGO_ENABLED = '1'
go test -race -timeout 18m ./internal/verify 2>&1 | Out-File -Encoding utf8 out.txt
Get-Content out.txt | Select-String -Pattern '^(ok|FAIL|---|panic|WARNING: DATA RACE|\s+---)' | Select-Object -First 150
"--- times"
Get-Content out.txt | Select-Object -Last 5
$global:LASTEXITCODE = 0
