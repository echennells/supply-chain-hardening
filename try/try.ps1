# Race checks: is there a C compiler that Go can use, and do they run?
Get-Command gcc, clang, cl, zig -ErrorAction SilentlyContinue | Format-Table Name, Source -AutoSize | Out-String -Width 200
gcc --version | Select-Object -First 1
go env GOARCH CC CGO_ENABLED
$env:CGO_ENABLED = '1'
foreach ($p in './internal/sys', './internal/safefs', './internal/trust', './internal/probe', './internal/report') {
  $t = Get-Date
  go test -race -count=1 $p 2>&1 | Select-Object -Last 15
  "$p took $([int]((Get-Date) - $t).TotalSeconds) s"
}
# What no test reaches.
$env:CGO_ENABLED = '0'
foreach ($p in 'sys', 'trust', 'safefs', 'probe', 'verify', 'report') {
  "=== COVER $p"
  go test -count=1 "-coverprofile=$p.out" "./internal/$p" 2>&1 | Select-Object -Last 3
  python -B try/cover.py "$p.out"
}
$global:LASTEXITCODE = 0
