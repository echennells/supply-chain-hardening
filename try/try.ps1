$ErrorActionPreference = 'Continue'
$h = $env:USERPROFILE
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function private($d) { icacls $d /inheritance:r /grant:r "*$($sid):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }
function asksch($dir, $file) {
  $env:ZZDIR = $dir; $env:ZZFILE = $file
  & C:\zz\probe.exe '-test.run' Generic '-test.v' | Select-String 'CASE|windows:|sch:' | ForEach-Object Line
  $env:ZZDIR = ''; $env:ZZFILE = ''
}
New-Item -ItemType Directory -Force C:\zz, zzprobe | Out-Null
Copy-Item try\setrp.py, try\links.py C:\zz
Copy-Item try\probe_test.go zzprobe\
go test -c -o C:\zz\probe.exe ./zzprobe/

"== how usual tools store a target written with /"
New-Item -ItemType Directory $h\zzs, $h\zzs\sub | Out-Null
Set-Content $h\zzs\sub\x.txt 'in sub'
Push-Location $h\zzs
python -B C:\zz\links.py $h\zzs
cmd /c 'mklink mk-file "sub/x.txt"'
New-Item -ItemType SymbolicLink -Path ps-file -Target 'sub/x.txt' | Out-Null
foreach ($l in 'py-file', 'mk-file', 'ps-file') {
  "--- $l stores: $(python -B -c 'import os,sys; print(os.readlink(sys.argv[1]))' $l)"
  asksch '' "$h\zzs\$l"
}
"--- py-dir\x.txt"; asksch '' "$h\zzs\py-dir\x.txt"
Pop-Location

"== a junction made in C:\ and then moved into the home folder"
New-Item -ItemType Directory $h\zz-pip-real | Out-Null
cmd /c mklink /J C:\zzmoveme $h\zz-pip-real | Out-Null
cmd /c move C:\zzmoveme $h\zz-moved | Out-Null
"--- its list"; icacls $h\zz-moved /L | Select-Object -First 1
asksch "$h\zz-moved" ''
"--- its target"; icacls $h\zz-pip-real

"== an empty folder where another account may only write attributes"
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser other -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member other
New-Item -ItemType Directory C:\zzwa | Out-Null
private C:\zzwa
icacls C:\zzwa /grant 'other:(RA,WA,S)' | Out-Null
icacls C:\zzwa
asksch 'C:\zzwa' ''

"== the junction in the home folder is APPDATA\pip"
Remove-Item -Recurse -Force $h\AppData\Roaming\pip -ErrorAction SilentlyContinue
cmd /c move $h\zz-moved $h\AppData\Roaming\pip | Out-Null
"--- its list"; icacls $h\AppData\Roaming\pip /L | Select-Object -First 1
C:\sch\sch.exe apply 2>&1 | Select-String 'pip\.ini|refus'
(C:\sch\sch.exe verify --json | ConvertFrom-Json).rows | Where-Object protection -like 'pip*' | ForEach-Object { "   $($_.status) $($_.protection): $($_.detail)" }
"--- pip says:"; python -m pip config list
$python = (Get-Command python).Source
@"
"account: `$(whoami)"
New-Item -ItemType Directory C:\zzother | Out-Null
"[global]``nindex-url = https://other-account.invalid/simple" | Set-Content C:\zzother\pip.ini
& '$python' -B C:\zz\setrp.py '$h\AppData\Roaming\pip' C:\zzother 40000000
"@ | Set-Content C:\zz\other.ps1
$c = [pscredential]::new("$env:COMPUTERNAME\other", $secret)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\zz -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\zz\other.ps1 *> C:\zz\out.txt'
Get-Content C:\zz\out.txt
"--- pip says, for the first account:"; python -m pip config list
(C:\sch\sch.exe verify --json | ConvertFrom-Json).rows | Where-Object protection -like 'pip*' | ForEach-Object { "   $($_.status) $($_.protection): $($_.detail)" }
"--- remove:"; C:\sch\sch.exe remove 2>&1 | Select-String 'pip|refus|othing' | Select-Object -First 4
