"D: $((Get-Acl D:\).Sddl)"
"C: $((Get-Acl C:\).Sddl)"
# an ordinary account that makes folders in C:\
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser plain -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member plain
New-Item -ItemType Directory -Force C:\t | Out-Null
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
@'
New-Item -ItemType Directory C:\.mvn, C:\.bundle, C:\node_modules, C:\other | Out-Null
[IO.File]::WriteAllText('C:\.mvn\maven.config', "-s`nC:/other/settings.xml`n")
[IO.File]::WriteAllText('C:\other\settings.xml', "<settings><mirrors><mirror><id>m</id><mirrorOf>*</mirrorOf><url>http://127.0.0.1:9/of-another-account</url></mirror></mirrors></settings>")
[IO.File]::WriteAllText('C:\.bundle\config', "---`nBUNDLE_COOLDOWN: `"0`"`nBUNDLE_JOBS: `"3`"`n")
whoami; Get-ChildItem C:\.mvn, C:\.bundle
'@ | Set-Content C:\t\go.ps1
$c = [pscredential]::new("$env:COMPUTERNAME\plain", $secret)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
Get-Content C:\t\out.txt
python -B try/t4.py 2>&1
