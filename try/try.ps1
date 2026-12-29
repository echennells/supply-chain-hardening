# A second drive as Windows formats it, and volumes that lie in a folder.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\vol | Out-Null
python -B try/fix.py
$env:CGO_ENABLED = '0'; go build -o C:\sch\sch-fixed.exe ./cmd/sch; "build of the changed sch: $LASTEXITCODE"
git diff --stat
git checkout -q -- internal
$h = $env:USERPROFILE
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
function Other([string]$text) {
  $text | Set-Content C:\t\other.ps1
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\other.ps1 *> C:\t\out.txt'
  Get-Content C:\t\out.txt; Remove-Item C:\t\out.txt
}
function Sch([string]$exe, [string]$what) {
  "-- $(Split-Path -Leaf $exe): $what"
  & $exe apply > C:\t\apply.txt 2>&1; $code = $LASTEXITCODE
  Select-String -Path C:\t\apply.txt -Pattern 'refused|cargo|^sch:' | Select-Object -First 6 | ForEach-Object { "   $($_.Line)" }
  "   apply: exit $code"
  if ($code -eq 0) { & $exe verify | Select-String 'cargo' | ForEach-Object { "   $($_.Line)" } }
  & $exe remove 2>&1 | Select-Object -Last 1 | ForEach-Object { "   $_" }
}
$private = @('/inheritance:r', '/grant:r', "*${own}:(OI)(CI)F", '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
[Environment]::OSVersion.VersionString
"== drives the machine has"
Get-PSDrive -PSProvider FileSystem | ForEach-Object { "$($_.Root)"; icacls $_.Root | Select-Object -SkipLast 2 }
"== a new NTFS volume, as Windows formats it"
"create vdisk file=C:\vol\a.vhdx maximum=300 type=expandable`nselect vdisk file=C:\vol\a.vhdx`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=second`nassign letter=V" | Set-Content C:\t\d.txt
diskpart /s C:\t\d.txt | Select-Object -Last 2
icacls V:\; (Get-Acl V:\).Sddl
New-Item -ItemType Directory V:\ann | Out-Null; icacls V:\ann @private | Out-Null
New-Item -ItemType Directory V:\ann\cargo | Out-Null
(Get-Acl V:\ann).Sddl
$env:CARGO_HOME = 'V:\ann\cargo'
foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') { Sch $exe 'CARGO_HOME in a private folder of that volume' }
"-- what the second account can do there"
Other @'
foreach ($do in { Rename-Item V:\ann other -ErrorAction Stop }, { Remove-Item V:\ann -Recurse -Force -Confirm:$false -ErrorAction Stop }, { Set-Content V:\ann\cargo\config.toml x -ErrorAction Stop }, { New-Item -ItemType Directory V:\made -ErrorAction Stop }) {
  try { & $do | Out-Null; "can: $do" } catch { "cannot: $do ($($_.Exception.Message))" }
}
'@
"-- a whole profile on that volume"
New-Item -ItemType Directory V:\ann\home, V:\ann\home\AppData, V:\ann\home\AppData\Roaming, V:\ann\home\AppData\Local | Out-Null
$keep = $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA
Remove-Item Env:CARGO_HOME
$env:USERPROFILE = 'V:\ann\home'; $env:APPDATA = 'V:\ann\home\AppData\Roaming'; $env:LOCALAPPDATA = 'V:\ann\home\AppData\Local'
foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') { Sch $exe 'profile folders on that volume' }
$env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA = $keep

"== the same volume mounted in a folder, its top folder private (a volume of one's own)"
icacls V:\ @private | Select-Object -Last 1
(Get-Acl V:\).Sddl
$v = (mountvol V: /L).Trim(); "volume: $v"
if (Test-Path "$h\.cargo") { Rename-Item "$h\.cargo" .cargo-before }
New-Item -ItemType Directory "$h\.cargo" | Out-Null
mountvol "$h\.cargo" $v
"$h\.cargo: $((Get-Item "$h\.cargo" -Force).Attributes) -> $((Get-Item "$h\.cargo" -Force).Target)"
Sch C:\sch\sch.exe '.cargo is that volume, mounted in the folder'
C:\sch\sch.exe apply > C:\t\apply.txt 2>&1
"files on the volume: $((Get-ChildItem V:\ -Force | Where-Object Name -like '*.toml').Name -join ' ')"
C:\sch\sch.exe remove | Select-Object -Last 1
"-- drive letter taken away: the volume is only in the folder"
mountvol V: /D
Sch C:\sch\sch.exe '.cargo is that volume, which has no letter'
mountvol V: $v
mountvol "$h\.cargo" /D; Remove-Item "$h\.cargo" -Force
"-- the profile is a folder of the volume, reached by a junction, as profile containers do"
New-Item -ItemType Directory V:\Profile, V:\Profile\AppData, V:\Profile\AppData\Roaming, V:\Profile\AppData\Local | Out-Null
cmd /c mklink /J C:\t\prof "$($v)Profile"
$env:USERPROFILE = 'C:\t\prof'; $env:APPDATA = 'C:\t\prof\AppData\Roaming'; $env:LOCALAPPDATA = 'C:\t\prof\AppData\Local'
Sch C:\sch\sch.exe 'profile through a junction to the volume'
$env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA = $keep
"-- can the second account make a junction to a volume by its name?"
Other "cmd /c mklink /J C:\ProgramData\second-link $($v)Profile; (Get-Acl C:\ProgramData\second-link).Owner"
$env:CARGO_HOME = 'C:\ProgramData\second-link\cargo'
Sch C:\sch\sch.exe 'CARGO_HOME through the junction of the second account'
Remove-Item Env:CARGO_HOME
exit 0
