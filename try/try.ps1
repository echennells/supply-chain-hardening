$env:CGO_ENABLED = '0'
$m = 'github.com/echennells/supply-chain-hardening/'
$pk = ('internal/safefs', 'internal/trust', 'internal/sys', 'internal/plan', 'cmd/sch' | ForEach-Object { $m + $_ }) -join ','
go test -timeout 15m "-coverpkg=$pk" -coverprofile all.out ./internal/... ./cmd/... 2>&1 | Select-String -Pattern '^(ok|FAIL|---)' | ForEach-Object { "$_".Substring(0, [Math]::Min(150, "$_".Length)) }
python -B try/cover.py all.out
$global:LASTEXITCODE = 0
