# A settings file that every account may change, in a folder where they may only look: sch replaces it by a private one.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\t\theirs | Out-Null
go build -o C:\t\judge.exe ./try/judge
$j = 'C:\t\judge.exe'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$base = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$own)"
Remove-Item Env:npm_config_prefix -ErrorAction SilentlyContinue
New-Item -ItemType Directory C:\r | Out-Null; & $j set C:\r "$base(A;;0x1200a9;;;BU)"
"ignore-scripts=false`nmin-release-age=0`n" | Set-Content -NoNewline C:\t\text.txt
$won = 0
foreach ($i in 1..12) {
  Remove-Item C:\t\done, C:\t\written, C:\t\race.txt -ErrorAction SilentlyContinue
  $d = "C:\r\h$i"
  New-Item -ItemType Directory $d | Out-Null; & $j set $d "$base(A;;0x1200a9;;;BU)" | Out-Null
  "fund=false" | Set-Content "$d\.npmrc"
  icacls "$d\.npmrc" /grant '*S-1-5-32-545:M' | Out-Null
  if ($i -eq 1) { & $j said $d "$d\.npmrc" }
  $env:HOME = $d
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -ArgumentList '-NoProfile', '-Command', "'ready' > C:\t\ready.txt; C:\t\judge.exe race $d ([IO.File]::ReadAllText('C:\t\text.txt')) *> C:\t\race.txt"
  foreach ($k in 1..40) { if (Test-Path C:\t\ready.txt) { break }; Start-Sleep -Milliseconds 250 }; Start-Sleep 1; Remove-Item C:\t\ready.txt
  C:\sch\sch.exe apply > C:\t\apply.txt 2>&1; $code = $LASTEXITCODE
  if ($i -eq 1) { Select-String -Path C:\t\apply.txt -Pattern 'npmrc|^sch:' | ForEach-Object { $_.Line } }
  $said = (& $j said "$d\.npmrc")[0]
  $rows = C:\sch\sch.exe verify | Select-String 'npm lifecycle|npm age'
  'x' | Set-Content C:\t\done
  foreach ($k in 1..30) { if (Test-Path C:\t\written) { break }; Start-Sleep 1 }; Start-Sleep 1
  $now = Get-Content "$d\.npmrc" -Raw
  $hit = $now.StartsWith('ignore-scripts=false')
  if ($hit) { $won++ }
  "round ${i}: apply exit $code; $said; changed afterwards by the other account: $hit"
  if ($hit -and $won -eq 1) { $rows; Get-Content C:\t\race.txt; "-- .npmrc now:"; ($now -split "`n")[0..5]; "-- npm in this session:"; npm config get ignore-scripts; C:\sch\sch.exe verify | Select-String 'npm lifecycle|npm age' }
  if ($i -eq 1 -and -not $hit) { Get-Content C:\t\race.txt }
  C:\sch\sch.exe remove > C:\t\remove.txt 2>&1
}
"changed afterwards in $won of 12 rounds"
exit 0
