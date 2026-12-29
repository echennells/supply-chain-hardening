# What a file keeps when sch replaces it, and what comes back with remove.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t | Out-Null
Remove-Item Env:PSModulePath -ErrorAction SilentlyContinue
$h = $env:USERPROFILE
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser backup-reader -Password $secret | Out-Null
$uv = "$env:APPDATA\uv\uv.toml"; $pip = "$env:APPDATA\pip\pip.ini"; $npm = "$h\.npmrc"; $yarn = "$h\.yarnrc.yml"; $bun = "$h\.bunfig.toml"
$cargo = "$h\.cargo\config.toml"; $gem = "$h\.gemrc"
function Show([string]$when) {
  "---- $when"
  foreach ($f in $npm, $yarn, $bun, $uv, $pip, $cargo, $gem) {
    if (-not (Test-Path $f)) { "$f  MISSING"; continue }
    $i = Get-Item $f -Force
    "$f  [$($i.Attributes)] created $($i.CreationTimeUtc.ToString('HH:mm:ss')) streams: $((Get-Item $f -Stream * -Force).Stream -join ' ')"
    "    " + [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]$f).Sddl
    icacls $f | Select-String 'Mandatory' | ForEach-Object { "    label:$_" }
  }
}
foreach ($f in $npm, $yarn, $bun, $uv, $pip, $cargo, $gem) { New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null }
"//registry.example.test/:_authToken=synthetic" | Set-Content $npm
"# mine`nnmHoistingLimits: none" | Set-Content $yarn
"# mine" | Set-Content $bun
"# mine" | Set-Content $uv
"# mine" | Set-Content $pip
"# mine" | Set-Content $cargo
"# mine" | Set-Content $gem
# the home folder lets one more account read, by inheritance: yarn, bun, gem have it from the folder
icacls $h /grant 'backup-reader:(OI)(CI)RX' | Select-Object -Last 1
# an entry of its own on the npm file and on pip's
icacls $npm /grant 'Users:R' | Select-Object -Last 1
icacls $pip /grant 'Users:R' | Select-Object -Last 1
# marks
Add-Content -Path $yarn -Stream note -Value 'kept?'
"encrypt:"; cipher /e $uv; cipher /c $uv
"encrypt npm:"; cipher /e $npm
"compress:"; compact /c $cargo | Select-Object -Last 3
icacls $gem /setintegritylevel H | Select-Object -Last 1
Show 'before'
C:\sch\sch.exe apply --accept-user-overwrite 2>&1 | Select-Object -Last 45
"exit $LASTEXITCODE"
Show 'after apply'
"copies:"; Get-ChildItem $h, (Split-Path $uv), (Split-Path $pip), "$h\.cargo" -Force -File | Where-Object Name -like '*~' | ForEach-Object { "$($_.FullName) [$($_.Attributes)] $([IO.FileSystemAclExtensions]::GetAccessControl($_).Sddl)" }
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 30
"exit $LASTEXITCODE"
Show 'after remove'
icacls $h /remove backup-reader | Select-Object -Last 1

"==== a volume in a folder, and a second drive"
New-Item -ItemType Directory C:\vol, C:\mnt | Out-Null
"create vdisk file=C:\vol\a.vhdx maximum=300 type=expandable`nselect vdisk file=C:\vol\a.vhdx`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=second`nassign letter=V`nassign mount=C:\mnt" | Set-Content C:\t\d.txt
diskpart /s C:\t\d.txt | Select-Object -Last 14
"V: list"; icacls V:\; (Get-Acl V:\).Sddl
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
New-Item -ItemType Directory V:\ann | Out-Null
icacls V:\ann /inheritance:r /grant:r "*${own}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Select-Object -Last 1
New-Item -ItemType Directory V:\ann\cargo | Out-Null
"== CARGO_HOME in a folder of its own on the second drive"
$env:CARGO_HOME = 'V:\ann\cargo'
C:\sch\sch.exe apply 2>&1 | Select-Object -Last 8; "exit $LASTEXITCODE"
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 2
"== could another account change V:\ann?"
icacls V:\ann
$env:CARGO_HOME = ''; Remove-Item Env:CARGO_HOME -ErrorAction SilentlyContinue
"== the folder .cargo is a mounted volume with a list of its own"
Remove-Item "$h\.cargo" -Recurse -Force
New-Item -ItemType Directory "$h\.cargo" | Out-Null
mountvol C:\mnt /D
$v = (mountvol V: /L).Trim()
mountvol "$h\.cargo" $v
icacls V:\ /inheritance:r /grant:r "*${own}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Select-Object -Last 1
(Get-Item "$h\.cargo" -Force).Attributes
C:\sch\sch.exe apply 2>&1 | Select-Object -Last 8; "exit $LASTEXITCODE"
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 2
mountvol "$h\.cargo" /D
Remove-Item "$h\.cargo" -Force
"== V: with a list of its own, CARGO_HOME there"
$env:CARGO_HOME = 'V:\ann\cargo'
C:\sch\sch.exe apply 2>&1 | Select-Object -Last 4; "exit $LASTEXITCODE"
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 2
Remove-Item Env:CARGO_HOME

"==== an administrator's window without administrator rights, files made with them"
"fund=false" | Set-Content $npm; (Get-Acl $npm).Owner
whoami /groups | Select-String 'S-1-5-32-544|Label'
"whoami /groups | Select-String 'S-1-5-32-544|Label'; C:\sch\sch.exe apply 2>&1 | Select-Object -Last 5; `"exit `$LASTEXITCODE`"; C:\sch\sch.exe verify | Select-Object -Last 4; C:\sch\sch.exe remove 2>&1 | Select-Object -Last 3; `"exit `$LASTEXITCODE`"" | Set-Content C:\t\basic.ps1
icacls C:\t /grant 'Everyone:(OI)(CI)F' | Out-Null
runas /trustlevel:0x20000 "powershell -NoProfile -ExecutionPolicy Bypass -Command C:\t\basic.ps1 *> C:\t\basic.txt; 'end' > C:\t\end.txt"
foreach ($i in 1..60) { if (Test-Path C:\t\end.txt) { break }; Start-Sleep 2 }
Get-Content C:\t\basic.txt
Get-Content $npm; (Get-Acl $npm).Sddl
exit 0
