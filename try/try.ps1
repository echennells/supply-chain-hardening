$env:CGO_ENABLED = '0'
python -B try/part.py
if ($LASTEXITCODE) { exit 1 }
go test -v -count=1 -timeout 18m -run 'TestD60_InventoryAgrees' ./internal/verify 2>&1 | Out-File -Encoding utf8 out.txt
Get-Content out.txt | Where-Object { $_ -match '^(ok|FAIL|---|panic|INV|DONE|\S+\.go:)|envinventory_test' } | ForEach-Object { "$_".Substring(0, [Math]::Min(260, "$_".Length)) } | Select-Object -First 900
$global:LASTEXITCODE = 0
