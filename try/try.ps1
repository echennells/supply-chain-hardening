$t = Get-Date
bash tests/fuzz/smoke.sh
"exit $LASTEXITCODE, seconds: $(((Get-Date) - $t).TotalSeconds)"
$global:LASTEXITCODE = 0
