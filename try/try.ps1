$ErrorActionPreference = 'Continue'
$h = $env:USERPROFILE
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function private($d) { icacls $d /inheritance:r /grant:r "*$($sid):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }
function rows($what) {
  $all = (C:\sch\sch.exe verify --json | ConvertFrom-Json).rows
  $all | Where-Object protection -like "$what*" | ForEach-Object { "   $($_.status) $($_.protection): $($_.detail)" }
}
"== " + [Environment]::OSVersion.VersionString
New-Item -ItemType Directory -Force C:\zz | Out-Null
Copy-Item try\setrp.py C:\zz

"== setup"
New-Item -ItemType Directory C:\zzopen, C:\zzopen\mine, C:\zzopen\mine\bin | Out-Null
private C:\zzopen\mine
Set-Content C:\zzopen\mine\bin\f.txt 'mine'
cmd /c subst Q: C:\zzopen\mine
"--- C:\zzopen"; icacls C:\zzopen
@"
create vdisk file=C:\zz\v.vhdx maximum=128 type=expandable
select vdisk file=C:\zz\v.vhdx
attach vdisk
create partition primary
format fs=ntfs quick label=zz
assign letter=V
"@ | Set-Content C:\zz\dp.txt
diskpart /s C:\zz\dp.txt | Select-Object -Last 4
"--- V:\"; icacls V:\
New-Item -ItemType Directory V:\private, $h\zzmnt | Out-Null
private V:\private
Set-Content V:\private\f.txt 'on the second volume'
Add-PartitionAccessPath -DriveLetter V -AccessPath "$h\zzmnt"
"--- V:\private"; icacls V:\private
New-Item -ItemType Directory $h\zz-cargo-home, C:\zzplain | Out-Null
cmd /c mklink /J C:\zzlink $h\zz-cargo-home
"--- the junction itself"; icacls C:\zzlink /L
"--- its target"; icacls $h\zz-cargo-home

"== names: what Windows reads and what sch reads"
New-Item -ItemType Directory zzprobe | Out-Null
Copy-Item try\probe_test.go zzprobe\
go test ./zzprobe/ -v -count=1 2>&1

"== CARGO_HOME is a junction made in C:\"
$env:CARGO_HOME = 'C:\zzlink'
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|zzlink|refus'
"--- written:"; Get-Content $h\zz-cargo-home\config.toml
rows cargo
"== CARGO_HOME is a plain new folder in C:\"
$env:CARGO_HOME = 'C:\zzplain'
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|zzplain|refus|othing'
"--- in the folder: $((Get-ChildItem C:\zzplain -Force).Name -join ' ')"

"== a second, ordinary account"
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser other -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member other
New-Item -ItemType Directory C:\zzwa | Out-Null
private C:\zzwa
icacls C:\zzwa /grant 'other:(RA,WA,S)' | Out-Null
$python = (Get-Command python).Source
@"
"account: `$(whoami)"
New-Item -ItemType Directory C:\zzother | Out-Null
"[alias]``nzzmarker = 'version'" | Set-Content C:\zzother\config.toml
"--- the junction in C:\"
& '$python' -B C:\zz\setrp.py C:\zzlink C:\zzother 40000000
"--- an empty folder where this account may only write attributes"
"try to add a file:"; try { Set-Content C:\zzwa\x 'x' -ErrorAction Stop; 'added' } catch { 'refused' }
& '$python' -B C:\zz\setrp.py C:\zzwa C:\zzother 100
"@ | Set-Content C:\zz\other.ps1
$c = [pscredential]::new("$env:COMPUTERNAME\other", $secret)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\zz -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\zz\other.ps1 *> C:\zz\out.txt'
Get-Content C:\zz\out.txt
"--- now, for the first account"
cmd /c dir /AL C:\ | Select-String 'zz'
$env:CARGO_HOME = 'C:\zzlink'
"--- cargo zzmarker (an alias that only the other account's config.toml has):"
cargo zzmarker 2>&1
rows cargo
"--- C:\zzwa by sch:"
go test ./zzprobe/ -run JunctionOthers -v -count=1 2>&1 | Select-String 'CASE|windows:|sch:'

"== CARGO_HOME is a folder link with j\..\ and j a junction"
New-Item -ItemType Directory $h\zze, $h\zze\cargo-real, $h\zzfar, $h\zzfar\deep, $h\zzfar\cargo-real | Out-Null
cmd /c mklink /J $h\zze\j $h\zzfar\deep
cmd /c mklink /D $h\zze\ch 'j\..\cargo-real'
Set-Content $h\zze\cargo-real\config.toml "[alias]`nzzbeside = 'version'"
$env:CARGO_HOME = "$h\zze\ch"
"--- cargo zzbeside (only the folder beside the link has this alias):"
cargo zzbeside 2>&1
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|zze|zzfar|refus'
"--- beside the link ($h\zze\cargo-real):"; Get-ChildItem $h\zze\cargo-real | ForEach-Object { "  [$($_.Name)]"; Get-Content $_.FullName }
"--- above the junction's target ($h\zzfar\cargo-real):"; Get-ChildItem $h\zzfar\cargo-real | ForEach-Object { "  [$($_.Name)]"; Get-Content $_.FullName }
rows cargo

"== CARGO_HOME written as \\?\"
New-Item -ItemType Directory $h\zzq | Out-Null
$env:CARGO_HOME = "\\?\$h\zzq"
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|zzq|refus'
"--- in zzq: $((Get-ChildItem $h\zzq -Force).Name -join ' ')"
rows cargo
cmd /c subst Q: /D
