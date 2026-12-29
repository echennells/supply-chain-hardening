python -B try/changed.py unjudged; cd C:\changed; python -B tests/windows/roundtrip.py C:\changed\sch.exe | Select-String "^(ok|FAILED)"
