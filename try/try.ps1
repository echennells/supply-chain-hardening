$ErrorActionPreference = 'Continue'
$env:CGO_ENABLED = '0'
Copy-Item -Recurse . C:\basetree
Copy-Item -Recurse -Force try\base\* C:\basetree\
Push-Location C:\basetree; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\schbase\sch.exe ./cmd/sch; Pop-Location
Get-ChildItem C:\sch, C:\schbase | Format-Table Name, Length
python -B try/t3.py
Write-Output '== an ordinary account and the two commands'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser ann -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member ann
New-Item -ItemType Directory -Force C:\t | Out-Null
Copy-Item C:\sch\sch.exe C:\t; icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\ann", $secret)
function As-Ann($name, $text) {
@"
`$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
`$own = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`$sid").ProfileImagePath
`$env:USERPROFILE = `$own; `$env:APPDATA = "`$own\AppData\Roaming"; `$env:LOCALAPPDATA = "`$own\AppData\Local"
`$env:HOMEDRIVE = Split-Path -Qualifier `$own; `$env:HOMEPATH = Split-Path -NoQualifier `$own
`$env:TEMP = `$env:TMP = "`$own\AppData\Local\Temp"; `$env:PSModulePath = ''
Set-Location C:\t
$text
"@ | Set-Content C:\t\go.ps1
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
  "--- $name"; Get-Content C:\t\out.txt
}
$write = @'
$env:CARGO_HOME = "V:\Users\ann\cargo-home"
try { "x" | Set-Content -ErrorAction Stop "$env:CARGO_HOME\cache.txt"; "ann can write a file there" } catch { "ann cannot write there: $_" }
$o = .\sch.exe apply 2>&1 | Out-String; "apply exit $LASTEXITCODE"
($o -split "`n") | Where-Object { $_ -match 'V:|refus|denied|cannot' } | Select-Object -First 4
"written: $(Test-Path $env:CARGO_HOME\config.toml)"
.\sch.exe remove 2>&1 | Select-Object -Last 1
'@
New-Item -ItemType Directory V:\Users | Out-Null
As-Ann 'makes her folder in V:\Users, as Windows left it' ('New-Item -ItemType Directory V:\Users\ann\cargo-home | Out-Null; icacls V:\Users\ann' + "`n" + $write)
icacls V:\Users /inheritance:d
icacls V:\Users /remove:g '*S-1-5-11'
icacls V:\Users
icacls V:\Users\ann
As-Ann 'after the two commands of the guide' $write
