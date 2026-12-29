$ErrorActionPreference = 'Continue'
$env:PYTHONUTF8 = '1'; $env:CGO_ENABLED = '0'
sc.exe config EFS start= demand | Out-Null
New-Item -ItemType Directory -Force C:\t | Out-Null
$own = [Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls C:\t /inheritance:r /grant:r "${own}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
Copy-Item try\*.py, C:\sch\sch.exe C:\t
Copy-Item try\sys_more_test.go.txt internal\sys\zz_more_windows_test.go
Copy-Item try\trust_more_test.go.txt internal\trust\zz_more_windows_test.go
go test -c -o C:\t\sys.test.exe ./internal/sys
go test -c -o C:\t\trust.test.exe ./internal/trust
git fetch -q --depth 1 origin f7f28243a296fde8f160ff7646336ecfe93133d5
git worktree add -f C:\before FETCH_HEAD 2>&1 | Select-Object -Last 1
Push-Location C:\before; go build -trimpath -o C:\t\before.exe ./cmd/sch; Pop-Location
Get-ChildItem C:\t | ForEach-Object Name
$python = (Get-Command python).Source
$creds = @{}
foreach ($n in 'first', 'second', 'third') {
  $secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
  New-LocalUser $n -Password $secret | Out-Null; Add-LocalGroupMember -Group Users -Member $n
  $creds[$n] = [pscredential]::new("$env:COMPUTERNAME\$n", $secret)
  New-Item -ItemType Directory "C:\t\out-$n" | Out-Null; icacls "C:\t\out-$n" /grant "${n}:(OI)(CI)M" | Out-Null
}
icacls C:\t /grant '*S-1-5-32-545:(WD)' | Out-Null
function Launch($who, $line) {
  $f = "C:\t\out-$who\" + [guid]::NewGuid().ToString('N')
  @"
`$env:PATH = '$($env:PATH -replace "'", "''")'
Set-Location C:\t
`$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
`$own = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`$sid").ProfileImagePath
`$env:USERPROFILE = `$own; `$env:APPDATA = "`$own\AppData\Roaming"; `$env:LOCALAPPDATA = "`$own\AppData\Local"
`$env:HOMEDRIVE = Split-Path -Qualifier `$own; `$env:HOMEPATH = Split-Path -NoQualifier `$own; `$env:USERNAME = '$who'
`$env:TEMP = `$env:TMP = "`$own\AppData\Local\Temp"; `$env:PYTHONUTF8 = '1'; `$env:PYTHONDONTWRITEBYTECODE = '1'
$line
"@ | Set-Content "$f.ps1"
  icacls "$f.ps1" /grant "${who}:R" | Out-Null
  $p = Start-Process powershell -Credential $creds[$who] -LoadUserProfile -WorkingDirectory C:\t -PassThru -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "$f.ps1 *> $f.txt"
  $null = $p.Handle
  return @{ p = $p; f = "$f.txt" }
}
function Finish($r) { $r.p.WaitForExit(); Get-Content $r.f | ForEach-Object { "   $_" } }
function As($who, $line) { Finish (Launch $who $line) }

'################ lists, holds, long paths: as an administrator'
$env:MORE_DIRS = ''
Push-Location internal\sys; C:\t\sys.test.exe '-test.v' '-test.run' 'TestMore(Creator|Long|Holds|Fsync|Lists|Creation)' 2>&1 | ForEach-Object { "$_" }; Pop-Location
'################ the same as an ordinary account'
As first "C:\t\sys.test.exe '-test.v' '-test.run' 'TestMore(Creator|Long|Lists|Creation)' 2>&1 | ForEach-Object { `"`$_`" }"

'################ a second volume'
New-Item -ItemType Directory C:\links, C:\links\vol | Out-Null
icacls C:\links /inheritance:r /grant:r "${own}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
@"
create vdisk file=C:\t\disk.vhdx maximum=128 type=expandable
select vdisk file=C:\t\disk.vhdx
attach vdisk
create partition primary
format fs=ntfs quick label=second
assign letter=V
assign mount=C:\links\vol
"@ | Set-Content C:\t\part.txt
diskpart /s C:\t\part.txt | Select-Object -Last 3
icacls V:\
icacls V:\ /inheritance:r /grant:r "${own}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
$env:MORE_BASE = 'C:\links'; $env:MORE_VOL = 'V:'
Push-Location internal\trust; C:\t\trust.test.exe '-test.v' '-test.run' 'TestMoreLinks|TestLinksAsWindows' 2>&1 | ForEach-Object { "$_" }; Pop-Location
subst Q: C:\links\q
mountvol V: /D
$env:MORE_DIRS = 'C:\links\vol\d1;Q:\in'
Push-Location internal\sys; C:\t\sys.test.exe '-test.v' '-test.run' 'TestMorePlaces' 2>&1 | ForEach-Object { "$_" }; Pop-Location
subst Q: /D

'################ a file that one other account may change'
foreach ($exe in 'sch.exe', 'before.exe') {
  "== $exe"
  $read = "& '$python' -B C:\t\second.py read C:\Users\first\AppData\Roaming\pip\pip.ini C:\Users\first\.yarnrc.yml C:\Users\first\.cargo\config.toml C:\Users\first\.gemrc"
  As first "`$env:SCH='C:\t\$exe'; & '$python' -B C:\t\first.py make second"
  'the third account, before'; As third $read
  As first "`$env:SCH='C:\t\$exe'; & '$python' -B C:\t\first.py apply"
  'the third account, after apply'; As third $read
  As first "`$env:SCH='C:\t\$exe'; & '$python' -B C:\t\first.py remove"
  'the third account, after remove'; As third $read
}

'################ another account tries each file while sch writes'
foreach ($grants in @('*S-1-5-32-545:(OI)(CI)RX'), @('*S-1-5-32-545:(OI)(CI)RX', '*S-1-3-1:(OI)(CI)(IO)F', '*S-1-5-11:(OI)(IO)M')) {
  Remove-Item -Recurse -Force C:\t\share -ErrorAction SilentlyContinue
  New-Item -ItemType Directory C:\t\share | Out-Null
  icacls C:\t\share /setowner first | Out-Null
  icacls C:\t\share /inheritance:r /grant:r 'first:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  foreach ($g in $grants) { icacls C:\t\share /grant $g | Out-Null }
  icacls C:\t\share
  As first 'New-Item -ItemType Directory C:\t\share\home, C:\t\share\cargo, C:\t\share\home\.bundle | Out-Null'
  $a = Launch second "& '$python' -B C:\t\second.py watch C:\t\share 45"
  $b = Launch third "& '$python' -B C:\t\second.py watch C:\t\share 45"
  As first "& '$python' -B C:\t\first.py loop 40"
  Finish $a; Finish $b
}
'== the other account holds a file that it may read'
As first "Set-Content C:\t\share\cargo\config.toml '[net]'; Set-Content C:\t\share\home\.npmrc 'x=y'; icacls C:\t\share\cargo\config.toml /inheritance:r /grant:r 'first:F' '*S-1-5-32-545:R'"
$a = Launch second "& '$python' -B C:\t\second.py hold C:\t\share\cargo\config.toml 25"
Start-Sleep 8
As first "& '$python' -B C:\t\first.py holder"
Finish $a
As first "& '$python' -B C:\t\first.py holder"

'################ programs'
& $python -B C:\t\programs.py
'################ held files'
& $python -B C:\t\holds.py
'################ done'
