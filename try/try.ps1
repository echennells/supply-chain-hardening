$env:CGO_ENABLED = '0'
go vet ./...
"vet: $LASTEXITCODE"
$t = Get-Date
go test -json -timeout 17m ./... 2>&1 | Out-File -Encoding utf8 out.json
"exit $LASTEXITCODE, seconds: $(((Get-Date) - $t).TotalSeconds)"
python -B try/all.py out.json
$global:LASTEXITCODE = 0
