# Volumes that lie in a folder, the volume's top folder private to the account.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\vol | Out-Null
python -B try/fix.py
$env:CGO_ENABLED = '0'; go build -o C:\sch\sch-fixed.exe ./cmd/sch; "build of the changed sch: $LASTEXITCODE"
git checkout -q -- internal
$h = $env:USERPROFILE
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
$private = @('/inheritance:r', '/grant:r', "*${own}:(OI)(CI)F", '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
function Sch([string]$exe, [string]$what) {
  "-- $(Split-Path -Leaf $exe): $what"
  & $exe apply > C:\t\apply.txt 2>&1; $code = $LASTEXITCODE
  Select-String -Path C:\t\apply.txt -Pattern 'refused|cargo|^sch:' | Select-Object -First 4 | ForEach-Object { "   $($_.Line)" }
  "   apply: exit $code"
  if ($code -eq 0) { & $exe verify --json | ConvertFrom-Json | ForEach-Object rows | Where-Object protection -like 'cargo publish*' | ForEach-Object { "   verify: $($_.status) $($_.detail)" } }
  & $exe remove 2>&1 | Select-Object -Last 1 | ForEach-Object { "   $_" }
}
Set-Location C:\
"create vdisk file=C:\vol\a.vhdx maximum=300 type=expandable`nselect vdisk file=C:\vol\a.vhdx`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=second`nassign letter=V" | Set-Content C:\t\d.txt
diskpart /s C:\t\d.txt | Select-Object -Last 2
icacls V:\ @private | Select-Object -Last 1
icacls V:\ /remove:g '*S-1-5-11' '*S-1-5-32-545' | Select-Object -Last 1
(Get-Acl V:\).Sddl
$v = (mountvol V: /L).Trim(); "volume: $v"
if (Test-Path "$h\.cargo") { Rename-Item "$h\.cargo" .cargo-before }
New-Item -ItemType Directory "$h\.cargo" | Out-Null
mountvol "$h\.cargo" $v
"$h\.cargo: $((Get-Item "$h\.cargo" -Force).Attributes) -> $((Get-Item "$h\.cargo" -Force).Target)"
Sch C:\sch\sch.exe '.cargo is that volume, mounted in the folder'
C:\sch\sch.exe apply | Out-Null
"files on the volume: $((Get-ChildItem V:\ -Force -File).Name -join ' ')"
C:\sch\sch.exe remove | Select-Object -Last 1
mountvol V: /D
Sch C:\sch\sch.exe 'the same, the volume has no letter'
mountvol V: $v
mountvol "$h\.cargo" /D; Remove-Item "$h\.cargo" -Force
"-- the profile is a folder of the volume, reached by a junction from a private folder"
$keep = $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA
New-Item -ItemType Directory C:\p, V:\Profile, V:\Profile\AppData, V:\Profile\AppData\Roaming, V:\Profile\AppData\Local | Out-Null
icacls C:\p @private | Out-Null
cmd /c mklink /J C:\p\prof "$($v)Profile"
$env:USERPROFILE = 'C:\p\prof'; $env:APPDATA = 'C:\p\prof\AppData\Roaming'; $env:LOCALAPPDATA = 'C:\p\prof\AppData\Local'
Sch C:\sch\sch.exe 'profile through a junction to the volume'
$env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA = $keep
"-- a junction to the volume that the second account made"
"cmd /c mklink /J C:\ProgramData\second-link '$($v)Profile'; (Get-Item C:\ProgramData\second-link -Force).Target; (Get-Item C:\ProgramData\second-link -Force).GetAccessControl().Owner" | Set-Content C:\t\other.ps1
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\other.ps1 *> C:\t\out.txt'
Get-Content C:\t\out.txt
$env:CARGO_HOME = 'C:\ProgramData\second-link'
Sch C:\sch\sch.exe 'CARGO_HOME is the junction of the second account'
Remove-Item Env:CARGO_HOME

"-- a new volume as formatted, the changed build: CARGO_HOME in a private folder, verify in full"
"create vdisk file=C:\vol\b.vhdx maximum=300 type=expandable`nselect vdisk file=C:\vol\b.vhdx`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=third`nassign letter=W" | Set-Content C:\t\e.txt
diskpart /s C:\t\e.txt | Select-Object -Last 2
(Get-Acl W:\).Sddl
New-Item -ItemType Directory W:\ann | Out-Null; icacls W:\ann @private | Out-Null
New-Item -ItemType Directory W:\ann\cargo | Out-Null
$env:CARGO_HOME = 'W:\ann\cargo'
Sch C:\sch\sch.exe 'as built'
Sch C:\sch\sch-fixed.exe 'changed'
Remove-Item Env:CARGO_HOME
exit 0
