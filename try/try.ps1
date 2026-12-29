$env:PYTHONIOENCODING = "utf-8"; $env:CGO_ENABLED = "0"
python -B try/changed.py capitals; if ($LASTEXITCODE) { exit 1 }
Push-Location C:\changed; go test ./internal/winvars ./internal/render ./internal/verify -run "Variab|Registry|Tell|Text" 2>&1 | Select-String "^ok|FAIL"; Pop-Location
python -B tests/windows/project.py C:\changed\sch.exe C:\lab\tools pnpm=11.0.2 | Select-String 'FAILED|failed'
