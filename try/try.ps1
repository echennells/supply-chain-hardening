$env:PYTHONIOENCODING = "utf-8"; $env:CGO_ENABLED = "0"
python -B try/changed.py forgets; if ($LASTEXITCODE) { exit 1 }
python -B tests/windows/roundtrip.py C:\changed\sch.exe | Select-String "^FAILED|^    "; "round trip: exit $LASTEXITCODE"
