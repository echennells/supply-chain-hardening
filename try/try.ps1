"$([Environment]::OSVersion.Version) $((Get-CimInstance Win32_OperatingSystem).Caption)"
"ProgramData: $((Get-Acl C:\ProgramData).Sddl)"
"C: $((Get-Acl C:\).Sddl)"
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser plain -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member plain
New-Item -ItemType Directory -Force C:\t | Out-Null
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
@'
whoami
foreach ($f in 'C:\ProgramData\gemrc', 'C:\ProgramData\pip\pip.ini', 'C:\ProgramData\uv\uv.toml', 'C:\.npmrc', 'C:\.yarnrc.yml', 'C:\NuGet.Config', 'C:\.cargo\config.toml', 'C:\.mvn\maven.config') {
  try { if ((Split-Path $f) -notin 'C:\', 'C:\ProgramData') { New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null }
    [IO.File]::WriteAllText($f, "x`n"); "can make $f" } catch { "cannot make $f - $($_.Exception.InnerException.Message)" }
}
'@ | Set-Content C:\t\go.ps1
$c = [pscredential]::new("$env:COMPUTERNAME\plain", $secret)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
Get-Content C:\t\out.txt
Remove-Item -Recurse C:\.cargo, C:\ProgramData\pip, C:\ProgramData\uv -ErrorAction SilentlyContinue
"---- if a gemrc can stand there"
Set-Content C:\ProgramData\gemrc ":cooldown: 0`n:sources:`n- https://mirror.example.test/"
ruby -e 'p Gem.configuration[:cooldown], Gem.sources.to_a' 2>&1
gem install --no-document bundler -v 4.1.2 2>&1 | Select-Object -Last 1
C:\sch\sch.exe apply | Select-Object -Last 1
ruby -e 'p Gem.configuration[:cooldown], Gem.sources.to_a' 2>&1
C:\sch\sch.exe verify | Select-String 'bundler|gemrc|npm|maven|\.mvn'
