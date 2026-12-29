$env:CGO_ENABLED = '0'
foreach ($p in 'internal/sys', 'internal/safefs', 'internal/trust', 'internal/probe', 'internal/plan', 'cmd/sch') {
  "=== COVER $p"
  $n = $p.Replace('/', '-')
  go test -count=1 "-coverprofile=$n.out" "./$p" 2>&1 | Select-Object -Last 3
  python -B try/cover.py "$n.out"
}
$global:LASTEXITCODE = 0
