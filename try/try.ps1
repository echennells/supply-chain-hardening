$ProgressPreference = 'SilentlyContinue'
Set-Content dp.txt "create vdisk file=""C:\N.vhdx"" maximum=300 type=expandable`nselect vdisk file=""C:\N.vhdx""`nattach vdisk`ncreate partition primary`nassign letter=N`n"
diskpart /s dp.txt | Out-Null
Format-Volume -DriveLetter N -FileSystem NTFS -Force -Confirm:$false | Out-Null
"fresh N:"; (Get-Acl N:\).Sddl
mkdir C:\volume | Out-Null
"the folder before"; (Get-Acl C:\volume).Sddl
$p = Get-Partition -DriveLetter N
Add-PartitionAccessPath -DiskNumber $p.DiskNumber -PartitionNumber $p.PartitionNumber -AccessPath C:\volume
$guid = (Get-Volume -DriveLetter N).Path; $guid
"C:\volume"; (Get-Acl C:\volume).Sddl
"C:\volume\"; (Get-Acl C:\volume\).Sddl
icacls C:\volume\ /inheritance:r /remove '*S-1-1-0' '*S-1-5-11' '*S-1-5-32-545' '*S-1-3-0' /grant:r "$($env:USERNAME):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
"after icacls: N:, C:\volume, C:\volume\"
(Get-Acl N:\).Sddl; (Get-Acl C:\volume).Sddl; (Get-Acl C:\volume\).Sddl
mkdir C:\volume\home | Out-Null
"a folder there"; (Get-Acl N:\home).Sddl
$env:USERPROFILE = 'C:\volume\home'; $env:APPDATA = 'C:\volume\home\AppData\Roaming'; $env:LOCALAPPDATA = 'C:\volume\home\AppData\Local'
mkdir $env:APPDATA, $env:LOCALAPPDATA | Out-Null
C:\sch\sch.exe apply 2>&1 | Select-Object -First 6
$global:LASTEXITCODE = 0
