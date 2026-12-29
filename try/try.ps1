# Another account opens the temporary file that sch writes: a list it takes over, and a CREATOR GROUP entry.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\r | Out-Null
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
Remove-Item Env:npm_config_prefix -ErrorAction SilentlyContinue
$base = @('/inheritance:r', '/grant:r', "*${own}:(OI)(CI)F", '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX')
icacls C:\r @base | Out-Null
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-Command', 'whoami /groups | Select-String None,513 *> C:\t\groups.txt'
"groups of the second account: $(Get-Content C:\t\groups.txt)"

function Round([string]$exe, [string]$dir, [string]$file, [string]$text) {
  Remove-Item C:\t\done, C:\t\ready, C:\t\hold.txt, C:\t\hold.err -ErrorAction SilentlyContinue
  $p = Start-Process C:\t\hold.exe -Credential $c -WorkingDirectory C:\t -ArgumentList "$dir `"$text`"" -RedirectStandardOutput C:\t\hold.txt -RedirectStandardError C:\t\hold.err -PassThru
  foreach ($k in 1..80) { if (Test-Path C:\t\ready) { break }; Start-Sleep -Milliseconds 100 }
  & $exe apply > C:\t\apply.txt 2>&1; $script:code = $LASTEXITCODE
  Start-Sleep -Milliseconds 200
  'x' | Set-Content C:\t\done
  $p | Wait-Process -Timeout 60
}

foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') {
  "======== $(Split-Path -Leaf $exe)"
  "==== A: config.toml that Users may change, in a CARGO_HOME where they may only look"
  $won = 0
  foreach ($i in 1..6) {
    $d = "C:\r\a$i-$(Split-Path -LeafBase $exe)"
    New-Item -ItemType Directory $d | Out-Null
    "# mine" | Set-Content "$d\config.toml"
    icacls "$d\config.toml" /grant '*S-1-5-32-545:M' | Out-Null
    $env:CARGO_HOME = $d
    if ($i -eq 1) { "list before: $((Get-Acl "$d\config.toml").Sddl)" }
    Round $exe $d "$d\config.toml" '[registry]|global-min-publish-age = ''0 hours'''
    $now = Get-Content "$d\config.toml" -Raw
    $hit = $now.StartsWith('[registry]') -and $now -match "'0 hours'" -and $now.Length -lt 60
    if ($hit) { $won++ }
    "round ${i}: apply exit $code; changed by the other account after apply: $hit"
    if ($i -le 2) { Get-Content C:\t\hold.txt, C:\t\hold.err; "list now: $((Get-Acl "$d\config.toml").Sddl)" } else { Get-Content C:\t\hold.txt | Select-Object -Last 1 }
    if ($i -eq 1) { C:\sch\sch.exe verify | Select-String 'cargo' | ForEach-Object { "   verify: $($_.Line)" } }
    & $exe remove > C:\t\remove.txt 2>&1; "remove: $LASTEXITCODE"
  }
  "A: changed in $won of 6 rounds"
  Remove-Item Env:CARGO_HOME
  "==== B: the same for .npmrc in a HOME folder of its own"
  $won = 0
  foreach ($i in 1..4) {
    $d = "C:\r\b$i-$(Split-Path -LeafBase $exe)"
    New-Item -ItemType Directory $d | Out-Null
    "fund=false" | Set-Content "$d\.npmrc"
    icacls "$d\.npmrc" /grant '*S-1-5-32-545:M' | Out-Null
    $env:HOME = $d
    Round $exe $d "$d\.npmrc" 'min-release-age=0|ignore-scripts=false'
    $now = Get-Content "$d\.npmrc" -Raw
    $hit = $now.StartsWith('min-release-age=0')
    if ($hit) { $won++ }
    "round ${i}: apply exit $code; changed by the other account after apply: $hit"
    Get-Content C:\t\hold.txt | Select-Object -Last 1
    & $exe remove > C:\t\remove.txt 2>&1
  }
  "B: changed in $won of 4 rounds"
  Remove-Item Env:HOME
  foreach ($kind in 'with', 'without') {
    "==== C: a CARGO_HOME with no config.toml, $kind an inherit-only CREATOR GROUP entry"
    $won = 0
    foreach ($i in 1..4) {
      $d = "C:\r\c$i-$kind-$(Split-Path -LeafBase $exe)"
      New-Item -ItemType Directory $d | Out-Null
      icacls $d @base | Out-Null
      if ($kind -eq 'with') { icacls $d /grant '*S-1-3-1:(OI)(CI)(IO)F' | Out-Null }
      $env:CARGO_HOME = $d
      if ($i -eq 1) { "list of the folder: $((Get-Acl $d).Sddl)" }
      Round $exe $d "$d\config.toml" '[registry]|global-min-publish-age = ''0 hours'''
      $now = Get-Content "$d\config.toml" -Raw
      $hit = $now.Length -lt 60 -and $now -match "'0 hours'"
      if ($hit) { $won++ }
      "round ${i}: apply exit $code; changed by the other account after apply: $hit"
      if ($i -eq 1) { Get-Content C:\t\hold.txt, C:\t\hold.err; "list now: $((Get-Acl "$d\config.toml").Sddl)" } else { Get-Content C:\t\hold.txt | Select-Object -Last 1 }
      & $exe remove > C:\t\remove.txt 2>&1
    }
    "C $kind the entry: changed in $won of 4 rounds"
    Remove-Item Env:CARGO_HOME
  }
}
exit 0
