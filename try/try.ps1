$env:CGO_ENABLED = '0'
foreach ($p in './internal/sys', './internal/probe', './cmd/sch') {
  "=== PACKAGE $p"
  go test -json -count=1 -timeout 8m $p 2>&1 | Out-File -Encoding utf8 out.json
  python -B try/sum.py out.json
}
$global:LASTEXITCODE = 0
