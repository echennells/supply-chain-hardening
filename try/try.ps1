$ErrorActionPreference = 'Continue'
python -B try/t1.py 2>&1
''
'######## what an ordinary account can make'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
$name = 'plain'
New-LocalUser $name -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member $name
New-Item -ItemType Directory -Force C:\t | Out-Null
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
@'
whoami
foreach ($f in 'C:\ProgramData\gemrc','C:\.npmrc','C:\.yarnrc.yml','D:\.npmrc','D:\.yarnrc.yml','C:\ProgramData\pip\x','C:\ProgramData\uv\x','C:\.mvn\maven.config','C:\node_modules\x','C:\.bundle\config','C:\NuGet.Config','C:\ProgramData\NuGet\Config\x.config') {
  try { $d = Split-Path $f; if (-not (Test-Path $d)) { New-Item -ItemType Directory $d -ErrorAction Stop | Out-Null }
    [IO.File]::WriteAllText($f, "# x`n"); "can make  $f" } catch { "cannot    $f  $($_.Exception.InnerException.Message)" } }
'@ | Set-Content C:\t\go.ps1
$c = [pscredential]::new("$env:COMPUTERNAME\$name", $secret)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
Get-Content C:\t\out.txt
icacls C:\ ; icacls C:\ProgramData ; icacls D:\
