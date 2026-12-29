$env:PYTHONIOENCODING = "utf-8"; $env:CGO_ENABLED = "0"
python -B try/changed.py nolist; if ($LASTEXITCODE) { exit 1 }
python -B tests/windows/project.py C:\changed\sch.exe C:\lab\tools pnpm=12.29.0 | Select-String 'FAILED|failed'
