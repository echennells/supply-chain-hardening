# verify on a new volume, a profile reached by a junction, and the refusal for an entry of a gone account.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\vol | Out-Null
python -B try/fix.py
$env:CGO_ENABLED = '0'; go build -o C:\sch\sch-fixed.exe ./cmd/sch; "build of the changed sch: $LASTEXITCODE"
git checkout -q -- internal
$repo = $PWD.Path
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$private = @('/inheritance:r', '/grant:r', "*${own}:(OI)(CI)F", '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
"create vdisk file=C:\vol\b.vhdx maximum=300 type=expandable`nselect vdisk file=C:\vol\b.vhdx`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=second`nassign letter=W" | Set-Content C:\t\e.txt
diskpart /s C:\t\e.txt | Select-Object -Last 2
(Get-Acl W:\).Sddl
New-Item -ItemType Directory W:\ann | Out-Null; icacls W:\ann @private | Out-Null
"W:\.cargo there: $(Test-Path W:\.cargo); W:\.mvn there: $(Test-Path W:\.mvn)"
"drives: $((Get-PSDrive -PSProvider FileSystem).Root -join ' ')"
foreach ($d in (Get-PSDrive -PSProvider FileSystem).Root) { "$d owner: $((Get-Acl $d).Owner); .cargo there: $(Test-Path (Join-Path $d '.cargo'))" }
C:\sch\sch.exe apply | Select-Object -Last 1
foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') {
  foreach ($dir in 'C:\Users', 'W:\ann') {
    Set-Location $dir
    "-- $(Split-Path -Leaf $exe) verify, run in $dir"
    (& $exe verify --json | ConvertFrom-Json).rows | Where-Object { $_.protection -like 'cargo publish*' -or $_.protection -like 'maven settings*' } | ForEach-Object { "   $($_.status) $($_.protection): $($_.detail)" }
  }
}
Set-Location $repo
C:\sch\sch.exe remove | Select-Object -Last 1

"== a profile that is a folder of the volume, reached by a junction from a private folder"
icacls W:\ @private | Out-Null
icacls W:\ /remove:g '*S-1-5-11' '*S-1-5-32-545' | Out-Null
(Get-Acl W:\).Sddl
$v = (mountvol W: /L).Trim(); "volume: $v"
New-Item -ItemType Directory C:\prof-test | Out-Null
icacls C:\prof-test @private | Out-Null
(Get-Acl C:\prof-test).Sddl
New-Item -ItemType Directory W:\Profile, W:\Profile\AppData, W:\Profile\AppData\Roaming, W:\Profile\AppData\Local | Out-Null
cmd /c mklink /J C:\prof-test\ann "$($v)Profile"
$keep = $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA
$env:USERPROFILE = 'C:\prof-test\ann'; $env:APPDATA = 'C:\prof-test\ann\AppData\Roaming'; $env:LOCALAPPDATA = 'C:\prof-test\ann\AppData\Local'
foreach ($do in 'apply', 'remove') {
  C:\sch\sch.exe $do > C:\t\p.txt 2>&1; "$do exit $LASTEXITCODE"
  Select-String -Path C:\t\p.txt -Pattern 'refused|^sch:' | Select-Object -First 4 | ForEach-Object { "   $($_.Line)" }
  if ($do -eq 'apply') { "   on the volume: $((Get-ChildItem W:\Profile -Force).Name -join ' ')" }
}
$env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA = $keep

"== an entry for an account that does not exist"
New-Item -ItemType Directory C:\prof-test\kept | Out-Null
$acl = Get-Acl C:\prof-test\kept
$sid = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1111111111-2222222222-3333333333-1234')
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl C:\prof-test\kept $acl
(Get-Acl C:\prof-test\kept).Sddl
$env:CARGO_HOME = 'C:\prof-test\kept'
C:\sch\sch.exe apply 2>&1 | Select-String 'refused|^sch:' | ForEach-Object { $_.Line }
Remove-Item Env:CARGO_HOME
exit 0
