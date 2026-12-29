# A CREATOR GROUP entry, what a replaced file keeps, and an entry of a gone account.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\r, C:\w | Out-Null
go build -o C:\t\hold.exe ./try/hold
python -B try/fix.py
$env:CGO_ENABLED = '0'; go build -o C:\sch\sch-fixed.exe ./cmd/sch; "build of the changed sch: $LASTEXITCODE"
git diff --stat
git checkout -q -- internal
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$private = @('/inheritance:r', '/grant:r', "*${own}:(OI)(CI)F", '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
icacls C:\r @private '*S-1-5-32-545:(RX)' | Out-Null
Start-Process whoami -ArgumentList '/groups', '/fo', 'csv' -Credential $c -WorkingDirectory C:\t -Wait -RedirectStandardOutput C:\t\groups.txt
"groups of the second account:"; Get-Content C:\t\groups.txt | ForEach-Object { ($_ -split '","')[0, 2] -join '  ' }

function Round([string]$exe, [string]$dir, [string]$text) {
  Remove-Item C:\t\done, C:\t\ready, C:\t\hold.txt, C:\t\hold.err -ErrorAction SilentlyContinue
  $p = Start-Process C:\t\hold.exe -Credential $c -WorkingDirectory C:\t -ArgumentList "$dir `"$text`"" -RedirectStandardOutput C:\t\hold.txt -RedirectStandardError C:\t\hold.err -PassThru
  foreach ($k in 1..80) { if (Test-Path C:\t\ready) { break }; Start-Sleep -Milliseconds 100 }
  & $exe apply > C:\t\apply.txt 2>&1; $script:code = $LASTEXITCODE
  Start-Sleep -Milliseconds 200
  'x' | Set-Content C:\t\done
  $p | Wait-Process -Timeout 60
}
foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') {
  $won = 0
  "==== $(Split-Path -Leaf $exe): CREATOR GROUP inherit-only, Users may look at the folder itself only"
  foreach ($i in 1..5) {
    $d = "C:\r\g$i-$(Split-Path -LeafBase $exe)"
    New-Item -ItemType Directory $d | Out-Null
    icacls $d @private '*S-1-5-32-545:(RX)' | Out-Null
    icacls $d /grant '*S-1-3-1:(OI)(CI)(IO)F' | Out-Null
    $env:CARGO_HOME = $d
    if ($i -eq 1) { "list of the folder: $((Get-Acl $d).Sddl)" }
    Round $exe $d '[registry]|global-min-publish-age = ''0 hours'''
    $now = Get-Content "$d\config.toml" -Raw
    $hit = $now.Length -lt 60 -and $now -match "'0 hours'"
    if ($hit) { $won++ }
    "round ${i}: apply exit $code; changed by the other account after apply: $hit"
    if ($i -eq 1) { Get-Content C:\t\hold.txt, C:\t\hold.err; "list now: $((Get-Acl "$d\config.toml").Sddl)"; C:\sch\sch.exe verify | Select-String 'cargo publish' | ForEach-Object { "   verify: $($_.Line)" } } else { Get-Content C:\t\hold.txt | Select-Object -Last 1 }
    & $exe remove > C:\t\remove.txt 2>&1
  }
  "changed in $won of 5 rounds"
  Remove-Item Env:CARGO_HOME
}

"==== what a replaced file keeps"
$h = $env:USERPROFILE
New-LocalUser backup-reader -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member backup-reader
$r = [pscredential]::new("$env:COMPUTERNAME\backup-reader", $secret)
$uv = "$env:APPDATA\uv\uv.toml"; $pip = "$env:APPDATA\pip\pip.ini"; $npm = "$h\.npmrc"; $yarn = "$h\.yarnrc.yml"; $bun = "$h\.bunfig.toml"
$cargo = "$h\.cargo\config.toml"; $gem = "$h\.gemrc"
$all = $npm, $yarn, $bun, $uv, $pip, $cargo, $gem
function Show([string]$when) {
  "---- $when"
  $text = ($all | ForEach-Object { "try { `$null = [IO.File]::ReadAllText('$_'); 'y' } catch { 'n' }" }) -join "`n"
  $text | Set-Content C:\t\read.ps1
  Start-Process powershell -Credential $r -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\read.ps1 *> C:\t\read.txt'
  $can = @(Get-Content C:\t\read.txt)
  $k = 0
  foreach ($f in $all) {
    $i = Get-Item $f -Force
    "$(Split-Path -Leaf $f) [$($i.Attributes)] streams: $((Get-Item $f -Stream * -Force).Stream -join ' '); read by backup-reader: $($can[$k]); $((Get-Acl $f).Sddl -replace '^.*?D:', 'D:' -replace 'S-1-5-21-[0-9-]+-(\d+)', 'acct-$1')"
    icacls $f | Select-String 'Mandatory' | ForEach-Object { "    label: $($_.Line.Trim())" }
    $k++
  }
}
foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') {
  "======== $(Split-Path -Leaf $exe)"
  icacls $h /remove backup-reader | Out-Null
  foreach ($f in $all) { Remove-Item $f -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null }
  "//registry.example.test/:_authToken=synthetic" | Set-Content $npm
  foreach ($f in $yarn, $bun, $uv, $pip, $cargo, $gem) { "# mine" | Set-Content $f }
  icacls $h /grant 'backup-reader:(OI)(CI)RX' | Out-Null
  icacls $pip /grant 'Users:R' | Out-Null
  Add-Content -Path $yarn -Stream note -Value 'kept?'
  cipher /e $uv | Out-Null; cipher /e $npm | Out-Null
  compact /c $cargo | Out-Null
  icacls $gem /setintegritylevel H | Out-Null
  Show 'before'
  & $exe apply --accept-user-overwrite > C:\t\a.txt 2>&1; "apply exit $LASTEXITCODE"
  Select-String -Path C:\t\a.txt -Pattern 'encrypt|stream|compress|integrity|refused' | Select-Object -First 5 | ForEach-Object { $_.Line }
  Show 'after apply'
  "copies:"; Get-ChildItem $h, (Split-Path $uv), "$h\.cargo" -Force -File | Where-Object Name -like '*~' | ForEach-Object { "  $($_.Name) [$($_.Attributes)]" }
  & $exe remove > C:\t\m.txt 2>&1; "remove exit $LASTEXITCODE"
  Select-String -Path C:\t\m.txt -Pattern 'narrower|refused' | Select-Object -First 8 | ForEach-Object { $_.Line }
  Show 'after remove'
  Get-ChildItem $h, (Split-Path $uv), (Split-Path $pip), "$h\.cargo" -Force -File | Where-Object Name -like '*~' | Remove-Item -Force
}
"==== a file that was private, moved into the folder that others may read"
New-Item -ItemType Directory C:\w\mine | Out-Null; icacls C:\w\mine @private | Out-Null
foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') {
  "-- $(Split-Path -Leaf $exe)"
  Remove-Item $yarn, $npm -Force -ErrorAction SilentlyContinue
  "# mine" | Set-Content C:\w\mine\y; "fund=false" | Set-Content C:\w\mine\n
  Move-Item C:\w\mine\y $yarn; Move-Item C:\w\mine\n $npm
  "before: $((Get-Acl $yarn).Sddl -replace '^.*?D:', 'D:' -replace 'S-1-5-21-[0-9-]+-(\d+)', 'acct-$1')"
  & $exe apply --accept-user-overwrite > C:\t\a.txt 2>&1; "apply exit $LASTEXITCODE"
  foreach ($f in $yarn, $npm) { "after:  $(Split-Path -Leaf $f) $((Get-Acl $f).Sddl -replace '^.*?D:', 'D:' -replace 'S-1-5-21-[0-9-]+-(\d+)', 'acct-$1')" }
  & $exe remove > C:\t\m.txt 2>&1
  Get-ChildItem $h -Force -File | Where-Object Name -like '*~' | Remove-Item -Force
}
icacls $h /remove backup-reader | Out-Null

"==== an entry for an account that does not exist"
New-Item -ItemType Directory C:\w\kept | Out-Null
icacls C:\w @private | Out-Null
$acl = Get-Acl C:\w\kept
$sid = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1111111111-2222222222-3333333333-1234')
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl C:\w\kept $acl
(Get-Acl C:\w\kept).Sddl
$env:CARGO_HOME = 'C:\w\kept'
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|^sch:' | ForEach-Object { $_.Line }
C:\sch\sch.exe verify 2>&1 | Select-String 'cargo publish' | ForEach-Object { $_.Line }
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 1
Remove-Item Env:CARGO_HOME
exit 0
