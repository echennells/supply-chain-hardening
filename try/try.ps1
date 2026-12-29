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
foreach ($case in @('80000000', '*S-1-5-32-545:(CI)RX'), @('C0000000', '*S-1-5-32-545:RX', '*S-1-5-32-545:(CI)(IO)M')) {
  foreach ($exe in 'C:\t\sch.exe', 'C:\t\before\sch.exe') {
    "################ $exe, the other account asks for $($case[0]), folder with $($case[1..9])"
    Share (@('first:(OI)(CI)F') + $case[1..9])
    New-Item -ItemType Directory C:\t\share\out | Out-Null; icacls C:\t\share\out /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    $w = Launch second "& '$python' -B C:\t\second.py $($case[0])"
    Start-Sleep 3
    RunAs first "`$env:SCH='$exe'; & '$python' -B C:\t\first.py write"
    Finish $w
  }
}
'################ done'
