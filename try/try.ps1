$ErrorActionPreference = 'Continue'
go build -o C:\sch\probe.exe ./try/probe
$h = $env:USERPROFILE
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function private($d) { icacls $d /inheritance:r /grant:r "*$($sid):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }
function rows($what) { (C:\sch\sch.exe verify --json | ConvertFrom-Json).rows | Where-Object protection -like "$what*" | ForEach-Object { "   $($_.status) $($_.protection): $($_.detail)" } }
function apply($show) { $o = C:\sch\sch.exe apply 2>&1; "   apply: exit $LASTEXITCODE"; $o | Select-String $show | Select-Object -First 4 | ForEach-Object { "     $_" } }
New-Item -ItemType Directory C:\t | Out-Null
Copy-Item try\point.py C:\t
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser other -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member other
$cred = [pscredential]::new("$env:COMPUTERNAME\other", $secret)
$python = (Get-Command python).Source
function asother($script) {
  "`$ErrorActionPreference='Stop'`r`n" + $script | Set-Content C:\t\other.ps1
  Start-Process powershell -Credential $cred -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\other.ps1 *> C:\Users\Public\out.txt'
  Get-Content C:\Users\Public\out.txt
}

"== 3. a subst drive for a private folder below a folder of C:\"
New-Item -ItemType Directory C:\zopen, C:\zopen\mine, C:\zopen\mine\cargo | Out-Null
private C:\zopen\mine
cmd /c subst Q: C:\zopen\mine
$env:CARGO_HOME = 'C:\zopen\mine\cargo'; "-- by its own name"; apply 'zopen|nothing'
$env:CARGO_HOME = 'Q:\cargo'; "-- by the drive letter"; apply 'Q:|nothing'
rows 'cargo publish'
C:\sch\probe.exe Q:\ Q:\cargo
asother @'
Rename-Item C:\zopen zopen-was
New-Item -ItemType Directory C:\zopen\mine\cargo | Out-Null
"[alias]`nzzother = 'version'" | Set-Content C:\zopen\mine\cargo\config.toml
'@
"-- the first account: cargo zzother with CARGO_HOME=Q:\cargo"
cargo zzother 2>&1 | Select-Object -First 3
$env:CARGO_HOME = ''; cmd /c subst Q: /D
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 1

"== 2. a folder link and a junction made in C:\ by New-Item and mklink /D; %APPDATA%\pip as such a junction"
New-Item -ItemType Directory $h\pip-real | Out-Null
New-Item -ItemType Junction -Path C:\nj -Target $h\pip-real | Out-Null
cmd /c mklink /D C:\nd $h\pip-real | Out-Null
cmd /c mklink C:\nf $h\pip-real\f | Out-Null
foreach ($l in 'C:\nj', 'C:\nd', 'C:\nf') { icacls $l /L | Select-Object -First 1 }
Remove-Item -Recurse -Force $env:APPDATA\pip -ErrorAction SilentlyContinue
cmd /c move C:\nj $env:APPDATA\pip
(Get-Command python, py).Source; python --version; py --version
$env:PY_PYTHON = ''
apply 'pip\.ini|nothing'
rows 'pip'
"-- without the row for py: the pip of a virtual environment"
python -m venv $h\env
$old = $env:PATH; $env:PATH = "$h\env\Scripts;" + $env:PATH; $env:VIRTUAL_ENV = "$h\env"
rows 'pip'
python -m pip config list
asother @"
New-Item -ItemType Directory C:\pip-other | Out-Null
"[global]``nindex-url = https://registry.example.test/simple" | Set-Content C:\pip-other\pip.ini
& '$python' -B C:\t\point.py '$env:APPDATA\pip' C:\pip-other 40000000
"@
python -m pip config list
rows 'pip'
$env:PATH = $old; $env:VIRTUAL_ENV = ''
cmd /c rmdir $env:APPDATA\pip

"== 9. links in a cloned project"
& $h\env\Scripts\python -m pip install -q --index-url https://pypi.org/simple uv==0.13.15 2>&1 | Out-Null
$env:PATH += ";$h\env\Scripts"
Remove-Item -Recurse -Force $env:APPDATA\uv -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $env:APPDATA\uv, $h\elsewhere | Out-Null
Set-Content $env:APPDATA\uv\uv.toml "exclude-newer = '2005-01-01'"
Set-Content $h\elsewhere\uv.toml "exclude-newer = '2099-01-01'"
$name = Split-Path -Leaf $h
foreach ($target in "/Users/$name/elsewhere/uv.toml", "//localhost/C`$/Users/$name/elsewhere/uv.toml", "../elsewhere/uv.toml") {
  Remove-Item -Recurse -Force $h\src, $h\clone -ErrorAction SilentlyContinue
  git init -q $h\src
  $blob = ([Text.Encoding]::ASCII.GetBytes($target) | ForEach-Object { [char]$_ }) -join '' | & { process { [IO.File]::WriteAllText("$h\blob", $_) } }
  $blob = git -C $h\src hash-object -w "$h\blob"
  git -C $h\src update-index --add --cacheinfo "120000,$blob,uv.toml"
  git -C $h\src -c user.name=t -c user.email=t@example.test commit -q -m x
  git clone -q -c core.symlinks=true $h\src $h\clone
  "-- uv.toml in the project is a link to $target"
  cmd /c dir $h\clone | Select-String 'uv.toml'
  C:\sch\probe.exe $h\clone\uv.toml
  Push-Location $h\clone
  $o = 'six' | uv pip compile - --no-header --no-annotate 2>&1; "   uv in the project: exit $LASTEXITCODE $($o | Select-Object -First 1)"
  $d = C:\sch\sch.exe verify --json | ConvertFrom-Json
  "   verify names: [$($d.project_files.path)]"
  C:\sch\sch.exe verify | Select-String 'project' | Select-Object -First 4 | ForEach-Object { "      $_" }
  Pop-Location
}
Push-Location $h; $o = 'six' | uv pip compile - --no-header 2>&1; "   uv in the home folder: exit $LASTEXITCODE"; Pop-Location
exit 0
