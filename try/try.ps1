bash tests/fuzz/smoke.sh
"exit $LASTEXITCODE"
Get-ChildItem -Recurse -File internal -Include * | Where-Object { $_.FullName -match 'testdata\\fuzz' } | ForEach-Object { $_.FullName; Get-Content $_.FullName }
$global:LASTEXITCODE = 0
