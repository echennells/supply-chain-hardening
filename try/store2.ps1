# After store.ps1's own steps: py for another Python than the one of the Store.
$env:PATH = "$env:LOCALAPPDATA\Microsoft\WindowsApps;$env:SystemRoot\System32;$env:SystemRoot"
Get-ChildItem env: | Where-Object Name -match '^(PIP|PYTHON|VIRTUAL_ENV)' | Remove-Item
C:\sch\sch.exe apply | Select-Object -Last 1
py -0p
foreach ($v in '3.12', '3.13', '3.14', '') {
  if ($v) { $env:PY_PYTHON = $v } else { Remove-Item env:PY_PYTHON }
  "PY_PYTHON=$v py: $(py -m pip --version 2>&1) | python: $(python -m pip --version 2>&1)"
  foreach ($sch in 'C:\sch\before.exe', 'C:\sch\sch.exe') {
    $row = (& $sch verify --json | ConvertFrom-Json).rows | Where-Object protection -eq 'pip native age gate'
    "  $sch $($row.status) $($row.detail)"
  }
}
