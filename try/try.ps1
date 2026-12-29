foreach ($part in 'projects', 'shells', 'pythons') {
  python -B tests/windows/sessions.py C:\sch\sch.exe $part
  "exit $part $LASTEXITCODE"
}
