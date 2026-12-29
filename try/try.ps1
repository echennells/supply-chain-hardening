$env:CGO_ENABLED = '0'
foreach ($p in './internal/trust', './internal/plan', './internal/composer', './internal/probe', './cmd/sch', './internal/verify') {
  "=== PACKAGE $p"
  go test -json -count=1 -timeout 8m $p 2>&1 | Out-File -Encoding utf8 out.json
  python -B try/sum.py out.json
}
$global:LASTEXITCODE = 0
