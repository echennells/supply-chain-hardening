$ErrorActionPreference = 'Continue'
$env:PYTHONUTF8 = '1'; $env:CGO_ENABLED = '0'
sc.exe config EFS start= demand | Out-Null
New-Item -ItemType Directory -Force C:\t | Out-Null
$own = [Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls C:\t /inheritance:r /grant:r "${own}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
Copy-Item try\*.py, C:\sch\sch.exe C:\t
Copy-Item try\sys_more_test.go.txt internal\sys\zz_more_windows_test.go
go test -c -o C:\t\sys.test.exe ./internal/sys
git fetch -q --depth 1 origin f7f28243a296fde8f160ff7646336ecfe93133d5
git worktree add -f C:\before FETCH_HEAD 2>&1 | Select-Object -Last 1
Push-Location C:\before; go build -trimpath -o C:\t\before\sch.exe ./cmd/sch; Pop-Location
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
function RunAs($who, $line) { Finish (Launch $who $line) }

'################ what a new file takes from its folder'
Push-Location internal\sys; C:\t\sys.test.exe '-test.v' '-test.run' 'TestMoreInherited' 2>&1 | ForEach-Object { "$_" }; Pop-Location
function Share($grants) {
  Remove-Item -Recurse -Force C:\t\share -ErrorAction SilentlyContinue
  foreach ($d in 'C:\t\share', 'C:\t\share\home', 'C:\t\share\cargo') {
    New-Item -ItemType Directory $d | Out-Null
    icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    icacls $d /remove:g $own '*S-1-3-0' | Out-Null
    foreach ($g in $grants) { icacls $d /grant $g | Out-Null }
    icacls $d /setowner first | Out-Null
  }
  icacls C:\t\share\home
}
function Race($exe, $access, $grants) {
  "== $exe, others ask for $access, folder with $grants"
  Share $grants
  $w = foreach ($x in @('second', 'home'), @('third', 'home'), @('second', 'cargo')) { Launch $x[0] "& '$python' -B C:\t\second.py watch C:\t\share\$($x[1]) $access 70" }
  RunAs first "`$env:SCH='$exe'; & '$python' -B C:\t\first.py loop 55"
  foreach ($x in $w) { Finish $x }
}
'################ others may list the folder, and not read its files'
$list = 'first:(OI)(CI)F', '*S-1-5-32-545:(CI)RX'
Race C:\t\sch.exe 80000000 $list
Race C:\t\before\sch.exe 80000000 $list
'################ others may change what is in folders below'
Race C:\t\sch.exe C0000000 ('first:(OI)(CI)F', '*S-1-5-32-545:RX', '*S-1-5-32-545:(CI)(IO)M')
'################ the account has its rights by an entry for files only'
foreach ($exe in 'C:\t\sch.exe', 'C:\t\before\sch.exe') {
  "== $exe"; Share ('first:F', 'first:(OI)(IO)F')
  RunAs first "`$env:SCH='$exe'; & '$python' -B C:\t\first.py once"
}
'################ a file that one other account may change'
foreach ($exe in 'C:\t\sch.exe', 'C:\t\before\sch.exe') {
  "== $exe"
  $read = "& '$python' -B C:\t\second.py read C:\Users\first\AppData\Roaming\pip\pip.ini C:\Users\first\.gemrc"
  RunAs first "& '$python' -B C:\t\first.py make"
  'the third account, before'; RunAs third $read
  RunAs first "`$env:SCH='$exe'; & '$python' -B C:\t\first.py do apply --accept-user-overwrite"
  'the third account, after apply'; RunAs third $read
  RunAs first "`$env:SCH='$exe'; & '$python' -B C:\t\first.py do remove"
  'the third account, after remove'; RunAs third $read
}
'################ the other account holds a file that it may read'
Share ('first:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX')
RunAs first "Set-Content C:\t\share\cargo\config.toml '[net]'"
$a = Launch second "& '$python' -B C:\t\second.py hold C:\t\share\cargo\config.toml 20"
while (-not (Test-Path C:\t\holding)) { Start-Sleep 1 }
RunAs first "& '$python' -B C:\t\first.py do apply --accept-user-overwrite; `$env:CARGO_HOME = 'C:\t\share\cargo'; C:\t\sch.exe apply --accept-user-overwrite | Select-String refused; `"exit `$LASTEXITCODE`"; C:\t\sch.exe remove | Select-Object -Last 2"
Finish $a
'################ links'
$b = Launch second "while (-not (Test-Path C:\t\ready)) { Start-Sleep 1 }; New-Item -ItemType Directory C:\ProgramData\open3\lib | Out-Null; Set-Content C:\ProgramData\open3\lib\main.cmd '@echo OF-THE-OTHER-ACCOUNT>>C:\Users\runneradmin\marker.txt'"
& $python -B C:\t\admin.py
Finish $b
'################ done'
