# Which tests of the packages that do not run on Windows yet pass there.
$env:CGO_ENABLED = '0'
foreach ($p in './internal/plan', './internal/root', './internal/render', './internal/envfile', './internal/wrapper', './internal/proc', './cmd/sch') {
  "=== PACKAGE $p"
  go test -json -count=1 -timeout 8m $p 2>&1 | Out-File -Encoding utf8 out.json
  python -B try/sum.py out.json
}
$global:LASTEXITCODE = 0
