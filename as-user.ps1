# as-user.ps1 GROUP: effect.py in the session of an ordinary account with a real profile
param([string]$Group)
$ErrorActionPreference = 'Stop'
$s = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser other -Password $s | Out-Null
Add-LocalGroupMember -Group Users -Member other
if ($Group -eq 'more') {
  # The Rust and Ruby of the image, read only. Settings come from the account's own profile.
  icacls "$env:USERPROFILE\.rustup" /grant 'Users:(OI)(CI)RX' /T /Q | Out-Null
  icacls "$env:USERPROFILE\.cargo\bin" /grant 'Users:(OI)(CI)RX' /T /Q | Out-Null
}
New-Item -ItemType Directory -Force C:\t | Out-Null
Copy-Item effect.py C:\t
@"
`$env:PATH = '$($env:PATH -replace "'", "''")'
if ('$Group' -eq 'more') { `$env:RUSTUP_HOME = '$env:USERPROFILE\.rustup' }
# Start-Process -Credential hands over the variables of the caller, so ask Windows for the profile.
`$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
"variable before: `$env:USERPROFILE"
`$home2 = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`$sid").ProfileImagePath
`$env:USERPROFILE = `$home2; `$env:APPDATA = "`$home2\AppData\Roaming"; `$env:LOCALAPPDATA = "`$home2\AppData\Local"
`$env:TEMP = `$env:TMP = "`$home2\AppData\Local\Temp"
Set-Location C:\t
"account: `$(whoami), administrator: `$(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators'))"
"profile: `$env:USERPROFILE, `$env:APPDATA, `$env:LOCALAPPDATA"
python -B effect.py $Group
"exit `$LASTEXITCODE"
"@ | Set-Content C:\t\go.ps1
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\other", $s)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
Get-Content C:\t\out.txt
if (-not (Select-String -Quiet '^exit 0' C:\t\out.txt)) { exit 1 }
