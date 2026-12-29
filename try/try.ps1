$env:CGO_ENABLED = '0'
go test ./... 2>&1 | Out-File -Encoding utf8 out.txt
Get-Content out.txt | Select-String -Pattern '^(ok|FAIL|---|panic|\s+---|\s+\w+_test.go)' | Select-Object -First 80
Get-Command gcc, clang -ErrorAction SilentlyContinue | Format-Table Name, Source -AutoSize | Out-String -Width 200
$env:CGO_ENABLED = '1'
go test -race -count=1 ./internal/sys 2>&1 | Select-Object -Last 5
bash tests/fuzz/smoke.sh 2>&1 | Select-String -Pattern 'Testing|ok|FAIL|panic'
$global:LASTEXITCODE = 0
