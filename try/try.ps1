$ErrorActionPreference = 'Continue'
$h = $env:USERPROFILE
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function private($d) { icacls $d /inheritance:r /grant:r "*$($sid):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }
function rows($what) {
  $all = (C:\sch\sch.exe verify --json | ConvertFrom-Json).rows
  $all | Where-Object protection -like "$what*" | ForEach-Object { "   $($_.status) $($_.protection): $($_.detail)" }
}
function asksch($dir, $file) {
  $env:ZZDIR = $dir; $env:ZZFILE = $file
  & C:\zz\probe.exe '-test.run' Generic '-test.v' | Select-String 'CASE|windows:|sch:' | ForEach-Object Line
  $env:ZZDIR = ''; $env:ZZFILE = ''
}
New-Item -ItemType Directory -Force C:\zz, zzprobe | Out-Null
Copy-Item try\setrp.py, try\links.py C:\zz
Copy-Item try\probe_test.go zzprobe\
go test -c -o C:\zz\probe.exe ./zzprobe/
"== drives on this machine"
Get-PSDrive -PSProvider FileSystem | ForEach-Object { "--- $($_.Root)"; icacls $_.Root }

"== how usual tools store a target written with /"
New-Item -ItemType Directory $h\zzs, $h\zzs\sub | Out-Null
Set-Content $h\zzs\sub\x.txt 'in sub'
Push-Location $h\zzs
python -B C:\zz\links.py $h\zzs
cmd /c 'mklink mk-file "sub/x.txt"'
New-Item -ItemType SymbolicLink -Path ps-file -Target 'sub/x.txt' | Out-Null
foreach ($l in 'py-file', 'mk-file', 'ps-file') { "--- $l"; fsutil reparsepoint query $l | Select-String 'Substitute|Print Name'; asksch '' "$h\zzs\$l" }
Pop-Location

"== a junction made in C:\ and then moved into the home folder"
New-Item -ItemType Directory $h\zz-pip-real | Out-Null
cmd /c mklink /J C:\zzmoveme $h\zz-pip-real
cmd /c move C:\zzmoveme $h\zz-moved
"--- the junction in the home folder"; icacls $h\zz-moved /L
asksch "$h\zz-moved" ''

"== an empty folder where another account may only write attributes"
New-Item -ItemType Directory C:\zzwa | Out-Null
private C:\zzwa

"== a folder of one account below a folder in C:\, reached by a subst drive"
New-Item -ItemType Directory C:\zzopen, C:\zzopen\mine, C:\zzopen\mine\cargo-home | Out-Null
private C:\zzopen\mine
cmd /c subst Q: C:\zzopen\mine
"--- CARGO_HOME by its own name"
$env:CARGO_HOME = 'C:\zzopen\mine\cargo-home'
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|zzopen|refus|othing' | Select-Object -First 3
"--- CARGO_HOME by the subst drive"
$env:CARGO_HOME = 'Q:\cargo-home'
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|Q:|refus'
rows 'cargo publish'
$env:CARGO_HOME = ''

"== a second volume"
@"
create vdisk file=C:\zz\v.vhdx maximum=128 type=expandable
select vdisk file=C:\zz\v.vhdx
attach vdisk
create partition primary
format fs=ntfs quick label=zz
assign letter=V
"@ | Set-Content C:\zz\dp.txt
diskpart /s C:\zz\dp.txt | Select-Object -Last 1
New-Item -ItemType Directory V:\private, V:\private\cargo-home, $h\zzmnt | Out-Null
private V:\private
Add-PartitionAccessPath -DriveLetter V -AccessPath "$h\zzmnt"
"--- CARGO_HOME on the volume mounted in the home folder"
$env:CARGO_HOME = "$h\zzmnt\private\cargo-home"
Remove-Item $h\.npmrc -ErrorAction SilentlyContinue
Get-ChildItem $h\AppData\Roaming\pip, $h\AppData\Roaming\uv -ErrorAction SilentlyContinue | Remove-Item
C:\sch\sch.exe apply 2>&1 | Select-String 'zzmnt|refus|othing|drive' | Select-Object -First 6
"   .npmrc written: $(Test-Path $h\.npmrc); uv.toml written: $(Test-Path $h\AppData\Roaming\uv\uv.toml)"
rows 'cargo publish'
$env:CARGO_HOME = ''
"--- the root of the volume with the entry that new folders in C:\ get"
icacls V:\ /grant '*S-1-5-11:(OI)(CI)M' | Out-Null
icacls V:\
"--- V:\private"; icacls V:\private
asksch 'V:\private' ''
$env:CARGO_HOME = 'V:\private\cargo-home'
C:\sch\sch.exe apply 2>&1 | Select-String 'V:|refus|othing' | Select-Object -First 4
$env:CARGO_HOME = ''

"== the second, ordinary account"
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser other -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member other
icacls C:\zzwa /grant 'other:(RA,WA,S)' | Out-Null
"--- C:\zzwa before, by sch"
asksch 'C:\zzwa' ''
$python = (Get-Command python).Source
@"
"account: `$(whoami)"
function try_(`$what, `$do) { try { & `$do; "`$what : done" } catch { "`$what : refused (`$(`$_.Exception.Message))" } }
New-Item -ItemType Directory C:\zzother | Out-Null
"--- the junction that lies in the first account's home folder"
& '$python' -B C:\zz\setrp.py '$h\zz-moved' C:\zzother 40000000
"--- the empty folder where this account may only write attributes"
& '$python' -B C:\zz\setrp.py C:\zzwa C:\zzother 100
"--- the private folder on the second volume, whose root has Modify for every account"
try_ 'add a file in V:\private' { Set-Content V:\private\x x -ErrorAction Stop }
try_ 'rename V:\private' { Rename-Item V:\private moved -ErrorAction Stop }
"--- the folder in C:\ above the subst target"
try_ 'rename C:\zzopen' { Rename-Item C:\zzopen zzopen-was -ErrorAction Stop }
New-Item -ItemType Directory C:\zzopen, C:\zzopen\mine, C:\zzopen\mine\cargo-home | Out-Null
"[alias]``nzzmarker = 'version'" | Set-Content C:\zzopen\mine\cargo-home\config.toml
"@ | Set-Content C:\zz\other.ps1
$c = [pscredential]::new("$env:COMPUTERNAME\other", $secret)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\zz -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\zz\other.ps1 *> C:\zz\out.txt'
Get-Content C:\zz\out.txt
"--- now, for the first account"
cmd /c dir /AL $h | Select-String 'zz-moved'
"--- cargo with CARGO_HOME=Q:\cargo-home, alias that only the other account wrote:"
$env:CARGO_HOME = 'Q:\cargo-home'
cargo zzmarker 2>&1
rows 'cargo publish'
asksch 'Q:\cargo-home' ''
cmd /c subst Q: /D
