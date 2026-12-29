# A profile that is a folder of a mounted volume, reached by a junction; the refusal for an entry of a gone account.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\vol | Out-Null
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$only = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$own)"
function Only([string]$p) {
  $acl = Get-Acl $p
  $acl.SetSecurityDescriptorSddlForm($only, 'Access')
  Set-Acl $p $acl
  (Get-Acl $p).Sddl
}
"create vdisk file=C:\vol\b.vhdx maximum=300 type=expandable`nselect vdisk file=C:\vol\b.vhdx`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=second`nassign letter=W" | Set-Content C:\t\e.txt
diskpart /s C:\t\e.txt | Select-Object -Last 2
icacls W:\ /grant "*${own}:(OI)(CI)F" | Select-Object -Last 1
icacls W:\ /remove:g '*S-1-5-11' '*S-1-5-32-545' | Select-Object -Last 1
(Get-Acl W:\).Sddl
$v = (mountvol W: /L).Trim(); "volume: $v"
New-Item -ItemType Directory C:\prof-test, W:\Profile, W:\Profile\AppData, W:\Profile\AppData\Roaming, W:\Profile\AppData\Local | Out-Null
Only C:\prof-test
cmd /c mklink /J C:\prof-test\ann "$($v)Profile"
mountvol W: /D
$keep = $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA
$env:USERPROFILE = 'C:\prof-test\ann'; $env:APPDATA = 'C:\prof-test\ann\AppData\Roaming'; $env:LOCALAPPDATA = 'C:\prof-test\ann\AppData\Local'
foreach ($do in 'apply', 'verify', 'remove') {
  C:\sch\sch.exe $do > C:\t\p.txt 2>&1; "$do exit $LASTEXITCODE"
  Select-String -Path C:\t\p.txt -Pattern 'refused|^sch[ :]|npm age|pip native' | Select-Object -First 4 | ForEach-Object { "   $($_.Line)" }
  if ($do -eq 'apply') { "   in the profile: $((Get-ChildItem C:\prof-test\ann\ -Force).Name -join ' ')" }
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
