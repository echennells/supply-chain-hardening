$ErrorActionPreference = 'Continue'
(Get-CimInstance Win32_OperatingSystem).Caption
@"
create vdisk file=$HOME\disk.vhdx maximum=200 type=expandable
select vdisk file=$HOME\disk.vhdx
attach vdisk
create partition primary
format fs=ntfs quick label=second
assign letter=V
"@ | Set-Content -Encoding ascii $HOME\disk.txt
diskpart /s $HOME\disk.txt | Select-Object -Last 2
'diskpart leaves'; icacls V:\
Format-Volume -DriveLetter V -FileSystem NTFS -Force -Confirm:$false | Out-Null
'Format-Volume leaves'; icacls V:\
cmd /c "format V: /fs:ntfs /q /y /v:third" | Select-Object -Last 2
'format leaves'; icacls V:\
'the drives of this machine'; Get-Volume | Format-Table DriveLetter, FileSystem, Size; Get-PSDrive -PSProvider FileSystem | ForEach-Object { icacls $_.Root }
Write-Output '== an ordinary account and the two commands'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser ann -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member ann
New-Item -ItemType Directory -Force C:\t | Out-Null
Copy-Item C:\sch\sch.exe C:\t; icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\ann", $secret)
function As-Ann($name, $text) {
@"
`$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
`$own = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`$sid").ProfileImagePath
`$env:USERPROFILE = `$own; `$env:APPDATA = "`$own\AppData\Roaming"; `$env:LOCALAPPDATA = "`$own\AppData\Local"
`$env:HOMEDRIVE = Split-Path -Qualifier `$own; `$env:HOMEPATH = Split-Path -NoQualifier `$own
`$env:TEMP = `$env:TMP = "`$own\AppData\Local\Temp"; `$env:PSModulePath = ''
Set-Location C:\t
$text
"@ | Set-Content C:\t\go.ps1
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
  "--- $name"; Get-Content C:\t\out.txt
}

$write = @'
$env:CARGO_HOME = "WHERE"
icacls $env:CARGO_HOME
try { "x" | Set-Content -ErrorAction Stop "$env:CARGO_HOME\cache.txt"; "ann can write a file there" } catch { "ann cannot write there: $_" }
$o = .\sch.exe apply 2>&1 | Out-String; "apply exit $LASTEXITCODE"
($o -split "`n") | Where-Object { $_ -match 'V:|refus|denied|cannot' } | Select-Object -First 4
"written: $(Test-Path $env:CARGO_HOME\config.toml)"
.\sch.exe remove 2>&1 | Select-Object -Last 1
'@
function Try-Guide($what) {
  Write-Output "=== $what"; icacls V:\
  cmd /c mkdir V:\Users
  As-Ann 'makes her folders' 'cmd /c mkdir V:\Users\ann\cargo-home V:\cargo-home'
  foreach ($c in @('V:\Users', 'V:\Users\ann\cargo-home'), @('V:\cargo-home', 'V:\cargo-home')) {
    As-Ann "before, $($c[1])" $write.Replace('WHERE', $c[1])
    icacls $c[0] /inheritance:d; icacls $c[0] /remove:g '*S-1-5-11'
    As-Ann "after the two commands for $($c[0]), $($c[1])" $write.Replace('WHERE', $c[1])
  }
  cmd /c rmdir /s /q V:\Users V:\cargo-home
}
Try-Guide 'the list that format leaves here'
# As the disk management of Windows 10 and 11 leaves a second drive.
icacls V:\ /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
foreach ($w in '*S-1-3-0', '*S-1-1-0') { icacls V:\ /remove:g $w | Out-Null }
icacls V:\ /grant '*S-1-5-11:M' '*S-1-5-11:(OI)(CI)(IO)M' | Out-Null
Try-Guide 'Authenticated Users may change, no entry for the creator'
@"
select vdisk file=$HOME\disk.vhdx
detach vdisk
"@ | Set-Content -Encoding ascii $HOME\disk.txt
diskpart /s $HOME\disk.txt | Select-Object -Last 1
Remove-Item $HOME\disk.vhdx, $HOME\disk.txt
python -B tests/windows/places.py C:\sch\sch.exe | Select-String 'FAILED|guide|failed|icacls V|second drive|as Windows'
