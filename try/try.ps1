$ErrorActionPreference = 'Continue'
git fetch -q --depth 1 origin 49f3073c539a6b9295c5400cf6eec7bbff646c86 2>&1 | Out-Null
git worktree add -q C:\earlier 49f3073c539a6b9295c5400cf6eec7bbff646c86 2>&1 | Out-Null
Push-Location C:\earlier; $env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\earlier\sch.exe ./cmd/sch; Pop-Location
"earlier: $((Get-Item C:\sch\earlier\sch.exe).Length)"
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
$name = 'Plain Test'
New-LocalUser $name -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member $name
New-Item -ItemType Directory -Force C:\t | Out-Null
Copy-Item try\*.py, C:\sch\sch.exe C:\t; New-Item -ItemType Directory C:\t\earlier | Out-Null; Copy-Item C:\sch\earlier\sch.exe C:\t\earlier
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
'=== an ordinary account'
Go first.py
$p = (Get-CimInstance Win32_UserProfile | Where-Object LocalPath -like '*Plain*').LocalPath
New-Item -ItemType Directory "$p\unpacked" | Out-Null
foreach ($f in $p, "$p\Downloads", "$p\unpacked") { "$f owner: $((Get-Acl $f).Owner)" }
(Get-Acl "$p\unpacked").Access | ForEach-Object { "   $($_.IdentityReference) $($_.FileSystemRights)" }
Go second.py
'=== as administrator'
python -B try/admin.py C:\sch\sch.exe 2>&1
