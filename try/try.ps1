$ErrorActionPreference = 'Continue'
'=== an ordinary account'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
$name = 'Plain Test'
New-LocalUser $name -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member $name
New-Item -ItemType Directory -Force C:\t | Out-Null
Copy-Item try\*.py, C:\sch\sch.exe C:\t
$python = (Get-Command python).Source
@"
`$env:PATH = '$($env:PATH -replace "'", "''")'
Set-Location C:\t
`$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
`$own = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`$sid").ProfileImagePath
`$env:USERPROFILE = `$own; `$env:APPDATA = "`$own\AppData\Roaming"; `$env:LOCALAPPDATA = "`$own\AppData\Local"
`$env:HOMEDRIVE = Split-Path -Qualifier `$own; `$env:HOMEPATH = Split-Path -NoQualifier `$own
`$env:TEMP = `$env:TMP = "`$own\AppData\Local\Temp"; `$env:PYTHONUTF8 = '1'
`$env:USERNAME = '$name'
& '$python' -B `$env:SCRIPT C:\t\sch.exe
"exit `$LASTEXITCODE"
"@ | Set-Content C:\t\go.ps1
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\$name", $secret)
function Go([string]$script) {
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "`$env:SCRIPT = '$script'; C:\t\go.ps1 *> C:\t\out.txt"
  Get-Content C:\t\out.txt
}
Go first.py
# An administrator puts a folder into the profile of the ordinary account, as a
# window opened as administrator with another account's password does.
$p = (Get-CimInstance Win32_UserProfile | Where-Object LocalPath -like '*Plain*').LocalPath
"profile: $p"
New-Item -ItemType Directory "$p\unpacked" | Out-Null
"owner: $((Get-Acl "$p\unpacked").Owner)"
Go second.py
'=== the install manager and VS Code, as administrator'
python -B try/manager.py C:\sch\sch.exe 2>&1
python -B try/code.py C:\sch\sch.exe 2>&1
