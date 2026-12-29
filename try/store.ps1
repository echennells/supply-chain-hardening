# store.ps1 SCH: Python from the Microsoft Store, whose pip can read a file of
# its own in place of the one where every other Python looks
param([string]$Sch)
$env:PATH = "$env:LOCALAPPDATA\Microsoft\WindowsApps;$env:SystemRoot\System32" # without the launcher py, which knows more Pythons
Get-ChildItem env: | Where-Object Name -match '^(PIP|PYTHON|VIRTUAL_ENV)' | Remove-Item
$failed = 0
function Row([string]$when) {
  $script:row = (& $Sch verify --json | ConvertFrom-Json).rows | Where-Object protection -eq 'pip native age gate'
  Write-Host "$when`: $($row.status) $($row.detail)"
}
function Check([bool]$ok, [string]$what) { if ($ok) { "ok      $what" } else { "FAILED  $what"; $script:failed = 1 } }
"python: $((Get-Item "$env:LOCALAPPDATA\Microsoft\WindowsApps\python.exe" -ErrorAction SilentlyContinue).Length) bytes"
Row 'no Python, only what stands in for one'
Check ($row.status -eq 'N/A') 'a stand-in counts as no Python'
winget install --id 9NCVDN91XZQP --source msstore --accept-package-agreements --accept-source-agreements --disable-interactivity | Select-Object -Last 1
python -m pip --version
if ($LASTEXITCODE) { 'the Store gives no Python on this machine'; exit 1 }
python -m pip install -q --user pip==26.3.1 2>&1 | Out-Null
python -m pip config set global.retries 3
Get-ChildItem "$env:LOCALAPPDATA\Packages" -Recurse -Filter pip.ini -ErrorAction SilentlyContinue | ForEach-Object { "its own: $($_.FullName)"; $script:own = $_.FullName }
Check ([bool]$own) 'pip of the Store writes a file of its own where there was none'
& $Sch apply | Select-Object -Last 1
Row 'after apply'
Check ($row.status -eq 'GAP' -and $row.detail.Contains('Microsoft Store')) 'verify says that this Python reads another file'
Remove-Item $own
Row 'without that file'
Check ($row.status -eq 'OK') 'the Store Python reads the file of sch'
$env:PATH += ";$env:SystemRoot"; $env:PY_PYTHON = '3.12'
$both = 'py', 'python' | ForEach-Object { & $_ -c 'import sys; print(sys.executable)' }
"py and python: $both"
Row 'with the launcher py'
Check ($both[0] -eq $both[1] -and $row.status -eq 'OK') 'py starts the same Python, under its other name'
& $Sch remove | Select-Object -Last 1
Check ($LASTEXITCODE -eq 0) 'remove ends well'
exit $failed
