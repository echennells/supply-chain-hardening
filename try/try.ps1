# Can another account give an existing junction below C:\ProgramData a new target, and does sch follow it?
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\w, C:\w\first, C:\w\other | Out-Null
go build -o C:\t\junct.exe ./try/junct
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
icacls C:\w /inheritance:r /grant:r "*${own}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
New-Item -ItemType Directory C:\ProgramData\shared-tools | Out-Null
New-Item -ItemType Junction -Path C:\ProgramData\shared-tools\current -Target C:\w\first | Out-Null
"(Get-Item) $((Get-Item C:\ProgramData\shared-tools\current -Force).Target)"
(Get-Acl C:\ProgramData\shared-tools\current).Sddl
$env:CARGO_HOME = 'C:\ProgramData\shared-tools\current'
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|refused|^sch:' | ForEach-Object { $_.Line }
"first: $((Get-ChildItem C:\w\first).Name -join ' '); other: $((Get-ChildItem C:\w\other).Name -join ' ')"
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 1
"-- the second account"
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-Command', 'C:\t\junct.exe C:\ProgramData\shared-tools\current C:\w\other *> C:\t\out.txt'
Get-Content C:\t\out.txt
"(Get-Item) $((Get-Item C:\ProgramData\shared-tools\current -Force).Target), owner $((Get-Acl C:\ProgramData\shared-tools\current).Owner)"
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|refused|^sch:' | ForEach-Object { $_.Line }
"first: $((Get-ChildItem C:\w\first).Name -join ' '); other: $((Get-ChildItem C:\w\other).Name -join ' ')"
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 1
Remove-Item Env:CARGO_HOME
exit 0
