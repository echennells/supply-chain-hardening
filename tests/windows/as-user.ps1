# as-user.ps1 SCH: roundtrip.py in the session of an ordinary account
#
# Start-Process -Credential hands over the variables of the caller, so the
# script asks Windows for the account's own folders first, as a sign-in does.
# With the caller's still in place, sch must refuse to write. At the end the
# ordinary account leaves settings where other accounts read them, and verify
# must say so to the caller.
param([string]$Sch)
$ErrorActionPreference = 'Stop'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
$name = 'Jörg Test' # a profile folder with a space and a letter outside ASCII
New-LocalUser $name -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member $name
New-Item -ItemType Directory -Force C:\t | Out-Null
Copy-Item "$PSScriptRoot\roundtrip.py", "$PSScriptRoot\account.py", $Sch C:\t
$python = (Get-Command python).Source
@"
`$env:PATH = '$($env:PATH -replace "'", "''")'
Set-Location C:\t
"account: `$(whoami)"
'== with the folders of the account that opened the window'
# PowerShell 5.1 hands over the new account's own, PowerShell 7 these.
`$env:USERPROFILE = '$env:USERPROFILE'; `$env:APPDATA = '$env:APPDATA'; `$env:LOCALAPPDATA = '$env:LOCALAPPDATA'
.\sch.exe apply
"refused: `$(`$LASTEXITCODE -ne 0)"
`$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
`$own = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`$sid").ProfileImagePath
`$env:USERPROFILE = `$own; `$env:APPDATA = "`$own\AppData\Roaming"; `$env:LOCALAPPDATA = "`$own\AppData\Local"
`$env:HOMEDRIVE = Split-Path -Qualifier `$own; `$env:HOMEPATH = Split-Path -NoQualifier `$own
`$env:TEMP = `$env:TMP = "`$own\AppData\Local\Temp"; `$env:PYTHONUTF8 = '1'
'== with its own'
& '$python' -B roundtrip.py C:\t\sch.exe
"exit `$LASTEXITCODE"
New-Item -ItemType Directory C:\.cargo, C:\.mvn, C:\ProgramData\pip | Out-Null
"--settings=C:\t\settings.xml" | Set-Content C:\.mvn\maven.config
"[registry]`nglobal-min-publish-age = '0 hours'" | Set-Content C:\.cargo\config.toml
"[install]`nuploaded-prior-to = 2099-01-01" | Set-Content C:\ProgramData\pip\pip.ini
New-Item -ItemType Directory C:\ProgramData\uv | Out-Null
"exclude-newer = '2099-01-01'" | Set-Content C:\ProgramData\uv\uv.toml
"@ | Set-Content C:\t\go.ps1
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$before = Get-ChildItem $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA -Force | ForEach-Object FullName
$c = [pscredential]::new("$env:COMPUTERNAME\$name", $secret)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
Get-Content C:\t\out.txt
# What this account makes belongs to it. The caller's own programs make folders at
# any time, as Windows does for its Start menu and Firefox (MEASURED).
$new = Get-ChildItem $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA -Force | ForEach-Object FullName |
  Where-Object { $_ -notin $before -and (Get-Acl -LiteralPath $_).Owner -eq "$env:COMPUTERNAME\$name" }
if ($new) { "FAILED  something new in the caller's folders: $new"; exit 1 }
foreach ($line in '^exit 0', '^refused: True') { if (-not (Select-String -Quiet $line C:\t\out.txt)) { "FAILED  no line $line"; exit 1 } }
python -m venv $HOME\uv; & $HOME\uv\Scripts\python -m pip install -q uv==0.13.15
$env:PATH += ";$HOME\uv\Scripts"
& $Sch apply | Select-Object -Last 1
$rows = (& $Sch verify --json | ConvertFrom-Json).rows
foreach ($want in @('cargo publish-age gate', 'C:\.cargo\config.toml'), @('maven settings honored', 'C:\.mvn'), @('pip native age gate', 'C:\ProgramData\pip\pip.ini'),
  @('uv age gate', 'C:\ProgramData\uv\uv.toml')) {
  $row = $rows | Where-Object protection -eq $want[0]
  "$($row.status) $($row.protection): $($row.detail)"
  if ($row.status -ne 'GAP' -or -not $row.detail.Contains($want[1])) { "FAILED  verify does not name $($want[1])"; exit 1 }
}
& $Sch remove | Select-Object -Last 1
exit $LASTEXITCODE
