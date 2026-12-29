'=== FuzzLauncherPython'; go test -count=1 -run '^$' -fuzz '^FuzzLauncherPython$' -fuzztime 480s -timeout 30m ./internal/verify 2>&1 | Select-Object -Last 45; Get-ChildItem -Recurse -File internal/verify/testdata/fuzz -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName; Get-Content $_.FullName }
$global:LASTEXITCODE = 0
