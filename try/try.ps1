$env:PYTHONIOENCODING = "utf-8"; $env:CGO_ENABLED = "0"
python -B try/changed.py quiet; if ($LASTEXITCODE) { exit 1 }
Push-Location C:\changed; go test ./internal/winvars ./internal/render ./internal/verify -run "Variab|Registry|Tell|Text" 2>&1 | Select-String "^ok|FAIL"; Pop-Location
python -B tests/windows/roundtrip.py C:\changed\sch.exe | Select-String "^FAILED|^    "; "round trip: exit $LASTEXITCODE"
python -B tests/windows/project.py C:\changed\sch.exe C:\lab\tools cargo=here | Select-Object -Last 3
