$ErrorActionPreference = 'Continue'
go build -o C:\sch\probe.exe ./try/probe
$h = $env:USERPROFILE
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function private($d) { icacls $d /inheritance:r /grant:r "*$($sid):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }
function rows($what) { (C:\sch\sch.exe verify --json | ConvertFrom-Json).rows | Where-Object protection -like "$what*" | ForEach-Object { "   $($_.status) $($_.protection): $($_.detail)" } }
function apply($show) { $o = C:\sch\sch.exe apply 2>&1; "   apply: exit $LASTEXITCODE"; $o | Select-String $show | Select-Object -First 4 | ForEach-Object { "     $_" } }
(Get-CimInstance Win32_OperatingSystem).Caption
New-Item -ItemType Directory C:\t | Out-Null
Copy-Item try\point.py C:\t
"== drives of this machine"
Get-PSDrive -PSProvider FileSystem | ForEach-Object { "-- $($_.Root)"; icacls $_.Root | Select-Object -SkipLast 1 }
"== new volumes, as this Windows formats them"
@"
create vdisk file=C:\t\v.vhdx maximum=300 type=expandable
select vdisk file=C:\t\v.vhdx
attach vdisk
create partition primary
format fs=ntfs quick label=second
assign letter=V
"@ | Set-Content C:\t\v.txt
diskpart /s C:\t\v.txt | Select-Object -Last 2
"-- V:\ (diskpart, NTFS)"; icacls V:\ | Select-Object -SkipLast 1
@"
create vdisk file=C:\t\w.vhdx maximum=60000 type=expandable
select vdisk file=C:\t\w.vhdx
attach vdisk
convert gpt
create partition primary
assign letter=W
"@ | Set-Content C:\t\w.txt
diskpart /s C:\t\w.txt | Select-Object -Last 2
try { Format-Volume -DriveLetter W -FileSystem NTFS -Confirm:$false -ErrorAction Stop | Out-Null; "-- W:\ (Format-Volume, NTFS)"; icacls W:\ | Select-Object -SkipLast 1 } catch { "   $_" }
try { Format-Volume -DriveLetter W -DevDrive -Confirm:$false -ErrorAction Stop | Out-Null; "-- W:\ (Dev Drive)"; icacls W:\ | Select-Object -SkipLast 1 } catch { "   $_" }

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

"== 5a. a private folder on V:\ as it was formatted"
New-Item -ItemType Directory V:\private, V:\private\cargo | Out-Null
private V:\private
icacls V:\private
C:\sch\probe.exe V:\ V:\private
$env:CARGO_HOME = 'V:\private\cargo'
Remove-Item $h\.npmrc -ErrorAction SilentlyContinue
apply 'V:|nothing'; rows 'cargo publish'
"   .npmrc written: $(Test-Path $h\.npmrc)"
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 1
"== 5b. the same after Authenticated Users got Modify on V:\, for what is new as well"
icacls V:\ /grant '*S-1-5-11:(OI)(CI)M' | Out-Null
icacls V:\ | Select-Object -SkipLast 1
C:\sch\probe.exe V:\ V:\private
apply 'V:|nothing'
"   .npmrc written: $(Test-Path $h\.npmrc)"
asother @"
"      `$(whoami)"
try_ 'add a file to V:\private' { Set-Content V:\private\f x }
try_ 'rename V:\private' { Rename-Item V:\private moved }
try_ 'delete V:\private' { [IO.Directory]::Delete('V:\private') }
try_ 'read V:\private' { Get-ChildItem V:\private | Out-Null }
try_ 'add a folder to V:\' { New-Item -ItemType Directory V:\new | Out-Null }
"-- the volume's root itself"
& '$python' -B C:\t\point.py V:\ C:\t 40000000
& '$python' -B C:\t\point.py V:\ C:\t 100
"@
$env:CARGO_HOME = ''

"== 4. the volume in a folder of the home folder"
New-Item -ItemType Directory $h\mnt | Out-Null
icacls V:\ /remove:g '*S-1-5-11' | Out-Null
icacls V:\ | Select-Object -SkipLast 1
Add-PartitionAccessPath -DriveLetter V -AccessPath "$h\mnt"
cmd /c dir /AL $h | Select-String mnt
C:\sch\probe.exe V:\private $h\mnt $h\mnt\private
$env:CARGO_HOME = "$h\mnt\private\cargo"
Set-Content $h\mnt\private\cargo\config.toml "[alias]`nzzmine = 'version'"
cargo zzmine 2>&1 | Select-Object -First 2
apply 'mnt|nothing'; rows 'cargo publish'
"   .npmrc written: $(Test-Path $h\.npmrc)"
"-- the same folder by its drive letter"
$env:CARGO_HOME = 'V:\private\cargo'; apply 'V:|nothing'
"   .npmrc written: $(Test-Path $h\.npmrc)"
exit 0
