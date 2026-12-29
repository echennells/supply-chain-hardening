$env:CGO_ENABLED = '0'
$p = (Get-MpPreference).DisableRealtimeMonitoring
"real-time protection off: $p"
$t = Get-Date
go test -timeout 17m -run 'TestD60_InventoryAgrees' ./internal/verify 2>&1 | Out-File -Encoding utf8 out.txt
"seconds: $(((Get-Date) - $t).TotalSeconds)"
Get-Content out.txt | Where-Object { $_ -match '^(ok|FAIL|---|panic)|envinventory_test' } | ForEach-Object { "$_".Substring(0, [Math]::Min(330, "$_".Length)) } | Select-Object -First 400
$global:LASTEXITCODE = 0
