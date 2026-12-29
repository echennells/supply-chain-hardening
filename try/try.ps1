# New files in a folder that hands an entry to the creator's group; files of a cloud drive.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\t\theirs | Out-Null
go build -o C:\t\judge.exe ./try/judge
$j = 'C:\t\judge.exe'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$base = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$own)"
New-Item -ItemType Directory C:\r | Out-Null
& $j set C:\r "$base(A;;0x1200a9;;;BU)"

foreach ($way in 'icacls', 'control') {
  "== sch apply with CARGO_HOME in such a folder, while another account looks on ($way)"
  Remove-Item C:\t\done, C:\t\written -ErrorAction SilentlyContinue
  New-Item -ItemType Directory "C:\r\$way" | Out-Null
  & $j set "C:\r\$way" "$base(A;;0x1200a9;;;BU)" | Out-Null
  if ($way -eq 'icacls') { icacls C:\r\icacls /grant '*S-1-3-1:(OI)(CI)(IO)F' | Select-Object -Last 1 }
  icacls "C:\r\$way"
  $env:CARGO_HOME = "C:\r\$way"
  $text = "[registry]`nglobal-min-publish-age = '0 hours'`n# "
  $text | Set-Content -NoNewline C:\t\text.txt
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -ArgumentList '-NoProfile', '-Command', "C:\t\judge.exe race C:\r\$way ([IO.File]::ReadAllText('C:\t\text.txt')) *> C:\t\race.txt"
  Start-Sleep 5
  C:\sch\sch.exe apply 2>&1 | Select-String 'cargo'
  "exit $LASTEXITCODE"
  & $j said "C:\r\$way\config.toml"
  'x' | Set-Content C:\t\done
  foreach ($i in 1..30) { if (Test-Path C:\t\written) { break }; Start-Sleep 1 }
  Start-Sleep 1; Get-Content C:\t\race.txt
  "config.toml now:"; Get-Content "C:\r\$way\config.toml" | Select-Object -First 5
  "cooldown.toml now:"; Get-Content "C:\r\$way\cooldown.toml" | Select-Object -First 5
  C:\sch\sch.exe remove 2>&1 | Select-Object -Last 3
}
Remove-Item Env:CARGO_HOME
"== a folder that MSYS2 makes with umask 027 and 022"
if (Test-Path C:\msys64\usr\bin\bash.exe) {
  C:\msys64\usr\bin\bash.exe -lc 'umask 027; mkdir -p /home/u027; umask 022; mkdir -p /home/u022; umask 007; mkdir -p /home/u007; mount | head -5'
  icacls C:\msys64\home\u027; icacls C:\msys64\home\u022; icacls C:\msys64\home\u007
  & $j said C:\msys64\home\u027 C:\msys64\home\u022
}

"== a cloud drive"
$root = "$env:USERPROFILE\Cloud"
"proj\.npmrc`tmin-release-age=0\nignore-scripts=false\n`ncargo\config.toml`t# mine, on the cloud drive\n[net]\nretry = 5\n`nproj2\.npmrc`tmin-release-age=0\nignore-scripts=false\n" | Set-Content C:\t\names.txt
$p = Start-Process python -ArgumentList '-B', "$PWD\try\cloud.py", $root -RedirectStandardInput C:\t\names.txt -RedirectStandardOutput C:\t\cloud.txt -RedirectStandardError C:\t\cloud-err.txt -PassThru -WindowStyle Hidden
foreach ($i in 1..20) { if (Test-Path C:\t\cloud-ready) { break }; Start-Sleep 1 }
Get-Content C:\t\cloud.txt, C:\t\cloud-err.txt
Get-ChildItem $root -Recurse -Force -File | ForEach-Object { "$($_.FullName) $($_.Length) $([int]$_.Attributes)" }
fsutil reparsepoint query "$root\proj\.npmrc" | Select-Object -First 4
fsutil reparsepoint query $root | Select-Object -First 4
C:\sch\sch.exe apply 2>&1 | Select-Object -Last 2
"-- verify in a project whose .npmrc is not on the disk"
Push-Location "$root\proj"
C:\sch\sch.exe verify 2>&1 | Select-String 'npm|project|npmrc' | Select-Object -First 12
Pop-Location
Get-Content C:\t\cloud.txt
Get-ChildItem "$root\proj" -Force -File | ForEach-Object { "$($_.FullName) $([int]$_.Attributes)" }
"-- the same project file on the disk"
New-Item -ItemType Directory "$env:USERPROFILE\plain" | Out-Null
"min-release-age=0`nignore-scripts=false" | Set-Content "$env:USERPROFILE\plain\.npmrc"
Push-Location "$env:USERPROFILE\plain"
C:\sch\sch.exe verify 2>&1 | Select-String 'npm|project|npmrc' | Select-Object -First 12
Pop-Location
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 1
"-- apply where cargo's file is not on the disk"
$env:CARGO_HOME = "$root\cargo"
C:\sch\sch.exe apply --accept-user-overwrite 2>&1 | Select-String 'cargo|sch:'
"exit $LASTEXITCODE"
Get-ChildItem "$root\cargo" -Force | ForEach-Object { "== $($_.Name) $($_.Length) $([int]$_.Attributes)"; if ($_.Name -notlike 'cool*') { Get-Content $_.FullName | Select-Object -First 4 } }
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 4
"after remove:"; Get-ChildItem "$root\cargo" -Force | ForEach-Object { "== $($_.Name) $($_.Length) $([int]$_.Attributes)"; Get-Content $_.FullName }
Get-Content C:\t\cloud.txt, C:\t\cloud-err.txt
'x' | Set-Content C:\t\cloud-end
exit 0
