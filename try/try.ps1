$ErrorActionPreference = 'Continue'
git -c core.autocrlf=false apply -R -p1 try/earlier.patch
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-earlier' -o C:\sch\earlier.exe ./cmd/sch
"build: $LASTEXITCODE"
git -c core.autocrlf=false apply -p1 try/earlier.patch
python -B try\paths.py
'== the same questions from an ordinary account'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser ann -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member ann
New-Item -ItemType Directory -Force C:\t | Out-Null
Copy-Item try\paths.py, C:\sch\sch.exe, C:\sch\earlier.exe C:\t
$python = (Get-Command python).Source
$machine = [Environment]::GetEnvironmentVariable('PATH', 'Machine')
@"
`$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
`$own = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`$sid").ProfileImagePath
`$env:USERPROFILE = `$own; `$env:APPDATA = "`$own\AppData\Roaming"; `$env:LOCALAPPDATA = "`$own\AppData\Local"
`$env:HOMEDRIVE = Split-Path -Qualifier `$own; `$env:HOMEPATH = Split-Path -NoQualifier `$own
`$env:TEMP = `$env:TMP = "`$own\AppData\Local\Temp"; `$env:PYTHONUTF8 = '1'
`$env:PATH = '$($machine -replace "'", "''")'
Set-Location C:\t
& '$python' -B paths.py ordinary C:\t
"@ | Set-Content C:\t\go.ps1
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\ann", $secret)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
Get-Content C:\t\out.txt
