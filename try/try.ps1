$ProgressPreference = 'SilentlyContinue'
function Disk($l, $extra) {
  $f = "C:\$l.vhdx"
  $size = if ($extra -like '*ReFS*') { 3000 } else { 300 }
  Set-Content dp.txt "create vdisk file=""$f"" maximum=$size type=expandable`nselect vdisk file=""$f""`nattach vdisk`ncreate partition primary`n$extra`nassign letter=$l`n"
  diskpart /s dp.txt | Select-String 'success|error' | Select-Object -Last 2
}
Disk 'G' 'format fs=ntfs quick'
"diskpart format: $((Get-Acl G:\).Sddl)"
Disk 'H' ''
format H: /FS:NTFS /Q /Y /V:x | Select-Object -Last 1
"format.com: $((Get-Acl H:\).Sddl)"
Disk 'I' ''
Format-Volume -DriveLetter I -FileSystem NTFS -Force -Confirm:$false | Out-Null
"Format-Volume: $((Get-Acl I:\).Sddl)"
Disk 'J' '#ReFS'
Format-Volume -DriveLetter J -FileSystem ReFS -Force -Confirm:$false | Out-Null
"Format-Volume ReFS: $((Get-Acl J:\).Sddl)"
Disk 'K' ''
$d = [wmi]"Win32_Volume.DeviceID='$((Get-Volume -DriveLetter K).UniqueId -replace '\\','\\')'"
(Get-WmiObject Win32_Volume -Filter "DriveLetter='K:'").Format('NTFS', $true, 4096, 'x', $false).ReturnValue
"Win32_Volume.Format: $((Get-Acl K:\).Sddl)"
"C: $((Get-Acl C:\).Sddl)"
if (Test-Path D:\) { "D: $((Get-Acl D:\).Sddl)" }
Get-Volume | Format-Table DriveLetter, FileSystemType | Out-String
"services that run as this account"
Get-CimInstance Win32_Service | Where-Object StartName -like '*NetworkService*' | ForEach-Object { "$($_.Name) $($_.State)" }
mkdir I:\homes\ann\AppData\Roaming, I:\homes\ann\AppData\Local | Out-Null
icacls I:\homes /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Select-Object -Last 1
$env:USERPROFILE = 'I:\homes\ann'; $env:APPDATA = 'I:\homes\ann\AppData\Roaming'; $env:LOCALAPPDATA = 'I:\homes\ann\AppData\Local'
C:\sch\sch.exe apply 2>&1 | Select-Object -First 6
$global:LASTEXITCODE = 0
