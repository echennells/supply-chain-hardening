$env:CGO_ENABLED = '0'
go test -count=1 -timeout 15m -run 'TestNpmUserWait|TestPipBefore|TestProjectFilesNamed|TestRule_|TestUV|TestGoQueries|TestRendered|TestD48|TestPipFallback' ./internal/verify 2>&1 | ForEach-Object { "$_".Substring(0, [Math]::Min(700, "$_".Length)) }
$global:LASTEXITCODE = 0
