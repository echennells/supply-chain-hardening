"=== as it is"
go test -count=1 -run 'TestTopOfDrive' ./internal/verify 2>&1 | Select-Object -Last 12 | ForEach-Object { "$_".Substring(0, [Math]::Min(400, "$_".Length)) }
"=== with the older file"
Copy-Item try/onwindows.old internal/verify/onwindows.go -Force
go test -count=1 -run 'TestTopOfDrive' ./internal/verify 2>&1 | Select-Object -Last 12 | ForEach-Object { "$_".Substring(0, [Math]::Min(400, "$_".Length)) }
$global:LASTEXITCODE = 0
