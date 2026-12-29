# What apply does to the access list of a settings file that others can read, or change.
foreach ($right in 'R', 'M') {
  "== others have $right"
  $rc = "$HOME\.npmrc"; "fund=false`n//registry.npmjs.org/:_authToken=0123" | Set-Content $rc
  icacls $rc /inheritance:r /grant "$($env:USERNAME):F" '*S-1-5-18:F' '*S-1-5-32-544:F' "*S-1-5-32-545:$right" | Out-Null
  icacls $rc
  C:\sch\sch.exe apply | Select-String 'npmrc|access|others|refused  '
  "apply exit $LASTEXITCODE"; icacls $rc
  C:\sch\sch.exe remove | Out-Null; "remove exit $LASTEXITCODE"; icacls $rc
  Remove-Item -Force $rc
}
exit 0
