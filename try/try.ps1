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
  "function try_(`$what, `$do) { try { & `$do; `"      other account: `$what : done`" } catch { `"      other account: `$what : refused (`$(`$_.Exception.Message))`" } }`r`n`$ErrorActionPreference='Stop'`r`n" + $script | Set-Content C:\t\other.ps1
  Start-Process powershell -Credential $cred -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\other.ps1 *> C:\Users\Public\out.txt'
  Get-Content C:\Users\Public\out.txt
}
asother '"   $(whoami); administrator: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544))"'

"== 2a. CARGO_HOME in a new folder of C:\, and behind a new junction of C:\ to a private folder"
New-Item -ItemType Directory C:\cargo-plain, $h\cargo-real | Out-Null
cmd /c mklink /J C:\cargo-link $h\cargo-real
icacls C:\cargo-link /L | Select-Object -First 1
icacls $h\cargo-real
$env:CARGO_HOME = 'C:\cargo-plain'; "-- plain folder"; apply 'cargo|nothing'
$env:CARGO_HOME = 'C:\cargo-link'; "-- junction"; apply 'cargo|nothing'
rows 'cargo publish'
C:\sch\probe.exe C:\cargo-plain C:\cargo-link
"-- the other account puts a folder of its own in the place of the junction, with usual commands"
asother @'
try_ 'rmdir C:\cargo-link' { cmd /c rmdir C:\cargo-link; if (Test-Path C:\cargo-link) { throw 'still there' } }
try_ 'mkdir C:\cargo-link' { New-Item -ItemType Directory C:\cargo-link | Out-Null }
"[alias]`nzzother = 'version'`n[registry]`nglobal-min-publish-age = '0 hours'" | Set-Content C:\cargo-link\config.toml
'@
"-- the first account: cargo zzother, an alias that only the other account wrote"
cargo zzother 2>&1 | Select-Object -First 3
rows 'cargo publish'

"== 2b. the other account points the junction at another private folder of the first one, before apply"
New-Item -ItemType Directory $h\cargo-real2, $h\work | Out-Null
Set-Content $h\work\config.toml "# a file of another program"
cmd /c mklink /J C:\cargo-link2 $h\cargo-real2 | Out-Null
asother "& '$python' -B C:\t\point.py C:\cargo-link2 '$h\work' 40000000"
$env:CARGO_HOME = 'C:\cargo-link2'; apply 'cargo|nothing'
"-- $h\work\config.toml now:"; Get-Content $h\work\config.toml | Select-Object -First 8
$env:CARGO_HOME = ''

"== 2c. a junction made in C:\ and moved to %APPDATA%\uv"
New-Item -ItemType Directory $h\uv-real | Out-Null
Remove-Item -Recurse -Force $env:APPDATA\uv -ErrorAction SilentlyContinue
cmd /c mklink /J C:\uvmove $h\uv-real | Out-Null
cmd /c move C:\uvmove $env:APPDATA\uv
icacls $env:APPDATA\uv /L | Select-Object -First 1
apply 'uv\.toml|nothing'
rows 'uv age'
asother @"
New-Item -ItemType Directory C:\uv-other | Out-Null
"exclude-newer = '2099-01-01'" | Set-Content C:\uv-other\uv.toml
& '$python' -B C:\t\point.py '$env:APPDATA\uv' C:\uv-other 40000000
"@
"-- what the first account reads as %APPDATA%\uv\uv.toml now:"; Get-Content $env:APPDATA\uv\uv.toml
rows 'uv age'
"-- a junction in the home folder that inherits: "
cmd /c mklink /J $h\plainlink $h\uv-real | Out-Null
icacls $h\plainlink /L

"== 2d. a junction on which others may only write attributes"
cmd /c mklink /J $h\walink $h\uv-real | Out-Null
icacls $h\walink /L /grant 'Users:(RA,WA,S)'
icacls $h\walink /L
C:\sch\probe.exe $h\walink
asother "& '$python' -B C:\t\point.py '$h\walink' C:\uv-other 100"
cmd /c dir /AL $h | Select-String 'walink'

"== 3. a subst drive for a private folder below a folder of C:\"
New-Item -ItemType Directory C:\zopen, C:\zopen\mine, C:\zopen\mine\cargo | Out-Null
private C:\zopen\mine
cmd /c subst Q: C:\zopen\mine
$env:CARGO_HOME = 'C:\zopen\mine\cargo'; "-- by its own name"; apply 'cargo|nothing'
$env:CARGO_HOME = 'Q:\cargo'; "-- by the drive letter"; apply 'cargo|nothing'
rows 'cargo publish'
asother @'
try_ 'rename C:\zopen' { Rename-Item C:\zopen zopen-was }
New-Item -ItemType Directory C:\zopen\mine\cargo | Out-Null
"[alias]`nzzother = 'version'" | Set-Content C:\zopen\mine\cargo\config.toml
'@
"-- the first account: cargo zzother with CARGO_HOME=Q:\cargo"
cargo zzother 2>&1 | Select-Object -First 3
rows 'cargo publish'
$env:CARGO_HOME = ''
cmd /c subst Q: /D

"== 8. an empty private folder on which another account may write attributes"
New-Item -ItemType Directory C:\zwa | Out-Null
private C:\zwa
icacls C:\zwa /grant 'other:(RA,WA,S)' | Out-Null
icacls C:\zwa
C:\sch\probe.exe C:\zwa
asother @"
try_ 'add a file' { Set-Content C:\zwa\f x }
& '$python' -B C:\t\point.py C:\zwa C:\uv-other 100
"@
cmd /c dir /AL C:\ | Select-String zwa
"-- the same with a file in the folder"
New-Item -ItemType Directory C:\zwb | Out-Null
private C:\zwb
Set-Content C:\zwb\f x
icacls C:\zwb /grant 'other:(RA,WA,S)' | Out-Null
asother "& '$python' -B C:\t\point.py C:\zwb C:\uv-other 100"
exit 0
