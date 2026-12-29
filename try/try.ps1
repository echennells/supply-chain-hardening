# The session tests about Python, then the install manager alone, seen by two builds.
$ErrorActionPreference = 'Continue'
Copy-Item -Recurse . C:\before
Copy-Item try\old\main.go.txt C:\before\cmd\sch\main.go
foreach ($f in 'askpass','onwindows','shellpath') { Copy-Item "try\old\$f.go.txt" "C:\before\internal\verify\$f.go" }
$env:CGO_ENABLED = '0'
Push-Location C:\before; go build -trimpath -o C:\before\sch.exe ./cmd/sch; Pop-Location
Remove-Item env:CGO_ENABLED
python -B tests\windows\sessions.py C:\sch\sch.exe pythons
"session tests: exit $LASTEXITCODE"
$own = "$env:LOCALAPPDATA\Python"
Get-ChildItem "$own\bin" | ForEach-Object Name
Get-Content "$own\bin\python.exe.__target__", "$own\bin\pip.exe.__target__" -ErrorAction SilentlyContinue
Get-ChildItem env: | Where-Object Name -match '^(PIP|PYTHON|VIRTUAL_ENV|PY_)' | Remove-Item
function Look([string]$label) {
  "== $label"
  foreach ($c in 'python -m pip --version', 'py -m pip --version', 'pip --version') { "   $c`: $(cmd /d /c $c 2>&1)" }
  foreach ($b in 'C:\before\sch.exe', 'C:\sch\sch.exe') {
    $row = (& $b verify --json | ConvertFrom-Json).rows | Where-Object protection -eq 'pip native age gate'
    "   [$b] $($row.status) | $($row.detail)"
  }
}
Set-Location $HOME
$system = 'C:\Windows\System32'
& C:\sch\sch.exe apply | Select-Object -Last 1
$env:PATH = "$own\bin;C:\Program Files\PyManager;$system"; Look 'starters, then the manager'
$env:PATH = "C:\Program Files\PyManager;$own\bin;$system"; Look 'the manager, then the starters'
$env:PATH = "$own\bin;$system"; Look 'starters only'
$env:PATH = "C:\Program Files\PyManager;$system"; Look 'the manager only'
$env:PATH = "$own\pythoncore-3.14-64;$own\pythoncore-3.14-64\Scripts;C:\Program Files\PyManager;$system"; Look 'the Python itself, then the manager'
Get-ChildItem "$own\bin\python*" | Remove-Item
$env:PATH = "$own\bin;C:\Program Files\PyManager;$system"; Look 'only the starters of pip, then the manager'
