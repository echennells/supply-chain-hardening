# Python environments and settings files on an ordinary account
$ErrorActionPreference = 'Continue'; $PSNativeCommandUseErrorActionPreference = $false
$sch = 'C:\sch\sch.exe'
New-Item -ItemType Directory -Force C:\t | Out-Null; Set-Location $HOME
"home $HOME  appdata $env:APPDATA"; python --version; (Get-Command python).Source
function Check($label) { "--- $label"; & $sch verify 2>&1 | Select-String -Pattern '^\S*\s*.*\bpip\b' | ForEach-Object { $_.Line.Substring(0, [Math]::Min(330, $_.Line.Length)) } | Select-Object -First 6 }
function Use($dir) { $env:VIRTUAL_ENV = $dir; $env:PATH = "$dir\Scripts;$script:base" }
$script:base = $env:PATH
function Package($dir, $name, $extra) {
  New-Item -ItemType Directory -Force "$dir\$name" | Out-Null; '' | Set-Content "$dir\$name\__init__.py"
  "[build-system]`nrequires=['setuptools']`nbuild-backend='setuptools.build_meta'`n[project]`nname='$name'`nversion='1.0'`n$extra" | Set-Content "$dir\pyproject.toml" }

"=== settings first"
& $sch apply --release-age-hours=168 --block-source-builds 2>&1 | Select-Object -Last 3
"=== venv"
python -m venv C:\t\v1; Use C:\t\v1; Check 'empty venv'
$env:PIP_ONLY_BINARY = ':none:'
python -m pip install -q setuptools coverage pywin32 wheel 2>&1 | Select-Object -Last 3
Package 'C:\t\flat one' 'flat_one' "[tool.setuptools]`npackages=['flat_one']"
Package 'C:\t\it''s' 'its_two' "[tool.setuptools]`npackages=['its_two']"
Package 'C:\t\src3\src' 'three' ''; Move-Item C:\t\src3\src\pyproject.toml C:\t\src3\pyproject.toml
foreach ($p in 'C:\t\flat one', 'C:\t\it''s', 'C:\t\src3') { python -m pip install -q --no-build-isolation -e $p 2>&1 | Select-Object -Last 2 }
Remove-Item Env:PIP_ONLY_BINARY
Get-ChildItem C:\t\v1\Lib\site-packages\*.pth, C:\t\v1\Lib\site-packages\__editable__*.py | ForEach-Object Name
Get-Content C:\t\v1\Lib\site-packages\__editable__*flat*.pth, C:\t\v1\Lib\site-packages\__editable__*three*.pth
Get-Content C:\t\v1\Lib\site-packages\__editable__*finder.py | Select-String '^MAPPING|^NAMESPACES|^PATH_PL'
Check 'editable installs, coverage, pywin32, setuptools'
'import os; os.environ["X"]="1"' | Set-Content C:\t\v1\Lib\site-packages\zz.pth; Check 'and a file that sch does not know'; Remove-Item C:\t\v1\Lib\site-packages\zz.pth
"=== virtualenv"
$env:PATH = $script:base; Remove-Item Env:VIRTUAL_ENV
$env:PIP_ONLY_BINARY = ':none:'; python -m pip install -q virtualenv 2>&1 | Select-Object -Last 2; Remove-Item Env:PIP_ONLY_BINARY
python -m virtualenv -q C:\t\v2; Get-Content C:\t\v2\pyvenv.cfg; Get-ChildItem C:\t\v2\Lib\site-packages\*.pth | ForEach-Object Name
Use C:\t\v2; Check 'virtualenv'
$env:PATH = $script:base; Remove-Item Env:VIRTUAL_ENV; python -m virtualenv -q --system-site-packages C:\t\v3; Use C:\t\v3; Check 'virtualenv with the packages of the system'
"=== a home that is no full path"
(Get-Content C:\t\v2\pyvenv.cfg) -replace '^home = .*', 'home = python' | Set-Content C:\t\v2\pyvenv.cfg; Use C:\t\v2; Check 'home = python'
$env:PATH = $script:base; Remove-Item Env:VIRTUAL_ENV; Check 'the Python of the machine'
"=== advice"
& $sch verify 2>&1 | Select-String 're-run' | ForEach-Object { $_.Line.Substring(0, [Math]::Min(260, $_.Line.Length)) } | Select-Object -First 6
& $sch remove 2>&1 | Select-Object -Last 2

"=== variables declined"
& $sch apply --env-layer=false --release-age-hours=72 2>&1 | Select-Object -Last 1
& $sch verify 2>&1 | Select-String 're-run|variables' | ForEach-Object { $_.Line.Substring(0, [Math]::Min(300, $_.Line.Length)) } | Select-Object -First 6
$v1 = (reg query HKCU\Environment) -join "`n"; & $sch apply --release-age-hours=72 2>&1 | Select-Object -Last 1; "variables changed by it: " + ($v1 -ne ((reg query HKCU\Environment) -join "`n"))
