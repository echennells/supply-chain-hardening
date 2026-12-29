# Second drives, volumes in a folder, and a window without administrator rights.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\t\theirs | Out-Null
go build -o C:\t\judge.exe ./try/judge
$j = 'C:\t\judge.exe'
$h = $env:USERPROFILE
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
function Other([string]$command) {
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "$command *> C:\t\out.txt"
  Get-Content C:\t\out.txt; Remove-Item C:\t\out.txt
}
function Sch([string]$what) {
  "-- $what"
  C:\sch\sch.exe apply > C:\t\apply.txt 2>&1; $code = $LASTEXITCODE
  Select-String -Path C:\t\apply.txt -Pattern 'refused|cargo|^sch:|npmrc' | ForEach-Object { "   $($_.Line)" }
  "   apply: exit $code"
  if ($code -eq 0) { C:\sch\sch.exe verify | Select-String 'cargo' | ForEach-Object { "   $_" } }
  C:\sch\sch.exe remove 2>&1 | Select-Object -Last 1 | ForEach-Object { "   $_" }
}
$private = @('/inheritance:r', '/grant:r', "*${own}:(OI)(CI)F", '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
[Environment]::OSVersion.VersionString
"== a second drive, as Windows formats it"
New-Item -ItemType Directory C:\vol | Out-Null
"create vdisk file=C:\vol\a.vhdx maximum=300 type=expandable`nselect vdisk file=C:\vol\a.vhdx`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=second`nassign letter=V" | Set-Content C:\t\d.txt
diskpart /s C:\t\d.txt | Select-Object -Last 2
& $j said V:\
New-Item -ItemType Directory V:\ann | Out-Null; icacls V:\ann @private | Out-Null
icacls V:\ann /remove:g '*S-1-5-32-544' | Out-Null; icacls V:\ann /grant '*S-1-5-32-544:(OI)(CI)F' | Out-Null
New-Item -ItemType Directory V:\ann\cargo | Out-Null
& $j said V:\ann V:\ann\cargo
$env:CARGO_HOME = 'V:\ann\cargo'
Sch 'CARGO_HOME in a folder of its own on it'
"== the same drive, every account may change what lies at its top (the list that many drives have)"
& $j set V:\ 'D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;AU)(A;OICI;0x1200a9;;;BU)'
& $j said V:\ V:\ann V:\ann\cargo
Sch 'CARGO_HOME in a folder of its own on it'
@'
foreach ($do in { Rename-Item V:\ann other -ErrorAction Stop }, { Remove-Item V:\ann -Recurse -Force -Confirm:$false -ErrorAction Stop }, { Set-Content V:\ann\cargo\config.toml x -ErrorAction Stop }, { New-Item -ItemType Directory V:\made -ErrorAction Stop }) {
  try { & $do | Out-Null; "can: $do" } catch { "cannot: $do ($($_.Exception.Message))" }
}
'@ | Set-Content C:\t\other.ps1
"-- what the second account can do"
Other 'C:\t\other.ps1'
Remove-Item Env:CARGO_HOME
"== drives that the machine has"
Get-PSDrive -PSProvider FileSystem | ForEach-Object { & $j said $_.Root }
"== .cargo is a volume of its own, mounted in the folder"
if (Test-Path "$h\.cargo") { Rename-Item "$h\.cargo" .cargo-before }
New-Item -ItemType Directory "$h\.cargo" | Out-Null
$v = (mountvol V: /L).Trim(); "volume: $v"
icacls V:\ @private | Select-Object -Last 1
mountvol "$h\.cargo" $v
Sch 'volume in the folder'
mountvol "$h\.cargo" /D; Remove-Item "$h\.cargo" -Force
"== .cargo is a junction to the drive"
cmd /c mklink /J "$h\.cargo" V:\ann\cargo
Sch 'junction to a drive'
cmd /c rmdir "$h\.cargo"
"== the whole profile on a volume of its own, C:\Users\... being where it is mounted"
$env:CARGO_HOME = "$h\mounted\cargo"
New-Item -ItemType Directory "$h\mounted" | Out-Null; mountvol "$h\mounted" $v; New-Item -ItemType Directory "$h\mounted\cargo" | Out-Null
Sch 'CARGO_HOME below such a volume'
mountvol "$h\mounted" /D; Remove-Item Env:CARGO_HOME

"== a list with entries against the account itself"
"fund=false" | Set-Content "$h\.npmrc"
icacls "$h\.npmrc" /deny "*${own}:(W)" | Select-Object -Last 1
& $j said "$h\.npmrc"
Sch 'the account may not write its .npmrc'
& $j said "$h\.npmrc"
icacls "$h\.npmrc" /reset | Out-Null; Remove-Item "$h\.npmrc" -Force
"== no list at all on .npmrc"
"fund=false" | Set-Content "$h\.npmrc"; & $j set "$h\.npmrc" 'D:NO_ACCESS_CONTROL'
& $j said "$h\.npmrc"
Sch 'no list'
& $j said "$h\.npmrc"
Remove-Item "$h\.npmrc" -Force

"== a window without administrator rights; .npmrc was made with them"
"fund=false" | Set-Content "$h\.npmrc"; "owner: $((Get-Acl "$h\.npmrc").Owner)"
@'
whoami /groups | Select-String 'S-1-5-32-544'
C:\sch\sch.exe apply > C:\t\basic-apply.txt 2>&1; "apply: exit $LASTEXITCODE"
Select-String -Path C:\t\basic-apply.txt -Pattern 'refused|^sch:|npmrc' | ForEach-Object { $_.Line }
C:\sch\sch.exe verify | Select-String 'npm|row' | Select-Object -First 6
C:\sch\sch.exe remove | Select-Object -Last 2; "remove: exit $LASTEXITCODE"
'@ | Set-Content C:\t\basic.ps1
runas /trustlevel:0x20000 "powershell -NoProfile -ExecutionPolicy Bypass -Command C:\t\basic.ps1 *> C:\t\basic.txt; 'end' > C:\t\end.txt"
foreach ($i in 1..90) { if (Test-Path C:\t\end.txt) { break }; Start-Sleep 2 }
Get-Content C:\t\basic.txt
Get-Content "$h\.npmrc"; & $j said "$h\.npmrc"
exit 0
