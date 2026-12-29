$env:CGO_ENABLED = '1'
$t = Get-Date
go test -race -count=1 -timeout 18m ./... 2>&1 | Out-File -Encoding utf8 out.txt
"exit $LASTEXITCODE, seconds: $(((Get-Date) - $t).TotalSeconds)"
"races: $((Select-String -Path out.txt -Pattern 'WARNING: DATA RACE').Count)"
Get-Content out.txt | Where-Object { $_ -match '^(ok|FAIL|---|panic)' } | ForEach-Object { "$_".Substring(0, [Math]::Min(200, "$_".Length)) }
$global:LASTEXITCODE = 0
