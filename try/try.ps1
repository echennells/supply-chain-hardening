# The same trials with a changed sch (try/patch.py) beside the one of the tree.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\t\theirs | Out-Null
go build -o C:\t\judge.exe ./try/judge
$j = 'C:\t\judge.exe'
python -B try/patch.py
git diff --stat
$env:CGO_ENABLED = '0'; go build -o C:\changed\sch.exe ./cmd/sch
if (-not (Test-Path C:\changed\sch.exe)) { 'no build'; exit 1 }
C:\changed\sch.exe preflight > C:\t\p.txt 2>&1; "the changed one runs: exit $LASTEXITCODE, $(Get-Content C:\t\p.txt -Tail 1)"; if ($LASTEXITCODE -ne 0) { exit 1 }
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null; New-LocalUser backup-reader -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$base = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$own)"
Remove-Item Env:npm_config_prefix -ErrorAction SilentlyContinue
New-Item -ItemType Directory C:\r | Out-Null; & $j set C:\r "$base(A;;0x1200a9;;;BU)"
"ignore-scripts=false`nmin-release-age=0`n" | Set-Content -NoNewline C:\t\text.txt
function Race([string]$sch, [string]$d, [string]$file) {
  Remove-Item C:\t\done, C:\t\written, C:\t\race.txt, C:\t\ready.txt -ErrorAction SilentlyContinue
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -ArgumentList '-NoProfile', '-Command', "'ready' > C:\t\ready.txt; C:\t\judge.exe race $d ([IO.File]::ReadAllText('C:\t\text.txt')) *> C:\t\race.txt"
  foreach ($k in 1..40) { if (Test-Path C:\t\ready.txt) { break }; Start-Sleep -Milliseconds 250 }; Start-Sleep 1
  & $sch apply > C:\t\apply.txt 2>&1; $code = $LASTEXITCODE
  'x' | Set-Content C:\t\done
  foreach ($k in 1..30) { if (Test-Path C:\t\written) { break }; Start-Sleep 1 }; Start-Sleep 1
  $hit = (Get-Content "$d\$file" -Raw).StartsWith('ignore-scripts=false')
  "${sch}: apply exit $code; $((& $j said "$d\$file")[0]); changed afterwards by the other account: $hit; $(Get-Content C:\t\race.txt -TotalCount 1)"
  & $sch remove > C:\t\remove.txt 2>&1
}
"== an .npmrc that every account may change"
foreach ($sch in 'C:\sch\sch.exe', 'C:\changed\sch.exe') { foreach ($i in 1..4) {
  $d = "C:\r\h$i$($sch[4])"
  New-Item -ItemType Directory $d | Out-Null; & $j set $d "$base(A;;0x1200a9;;;BU)" | Out-Null
  "fund=false" | Set-Content "$d\.npmrc"; icacls "$d\.npmrc" /grant '*S-1-5-32-545:M' | Out-Null
  $env:HOME = $d; Race $sch $d .npmrc } }
Remove-Item Env:HOME
"== CREATOR GROUP"
foreach ($sch in 'C:\sch\sch.exe', 'C:\changed\sch.exe') { foreach ($i in 1..3) {
  $d = "C:\r\g$i$($sch[4])"
  New-Item -ItemType Directory $d | Out-Null; & $j set $d "$base(A;;0x1200a9;;;BU)(A;OICIIO;FA;;;CG)" | Out-Null
  $env:CARGO_HOME = $d; Race $sch $d config.toml } }
Remove-Item Env:CARGO_HOME; Remove-Item "$env:USERPROFILE\.config\supply-chain-hardening" -Recurse -Force -ErrorAction SilentlyContinue
"== a home folder that one more account may read"
icacls $env:USERPROFILE /grant 'backup-reader:(OI)(CI)RX' | Out-Null
$files = "$env:USERPROFILE\.yarnrc.yml", "$env:USERPROFILE\.bunfig.toml", "$env:APPDATA\pip\pip.ini", "$env:USERPROFILE\.gemrc"
function Lists { $files | ForEach-Object { "$(Split-Path $_ -Leaf) $([IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]$_).GetSecurityDescriptorSddlForm('Access'))" } }
foreach ($sch in 'C:\changed\sch.exe', 'C:\sch\sch.exe') {
  foreach ($f in $files) { New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null; Remove-Item $f -Force -ErrorAction SilentlyContinue; '# mine' | Set-Content $f }
  icacls $files[2] /grant 'Users:R' | Out-Null
  $a = Lists; & $sch apply --accept-user-overwrite > C:\t\a.txt 2>&1; $e1 = $LASTEXITCODE; $b = Lists; & $sch remove > C:\t\r.txt 2>&1; $e2 = $LASTEXITCODE; $z = Lists
  "-- $sch (exit $e1, $e2)"
  foreach ($i in 0..3) { "$($a[$i].Split(' ')[0]): same list after apply: $($a[$i] -eq $b[$i]); after remove: $($a[$i] -eq $z[$i])" }
}
$env:GOFLAGS = '-mod=readonly'
exit 0
