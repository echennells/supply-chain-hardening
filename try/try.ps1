# What a file keeps when sch replaces it, and what comes back with remove.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t | Out-Null
python -B try/fix.py
$env:CGO_ENABLED = '0'; go build -o C:\sch\sch-fixed.exe ./cmd/sch; "build of the changed sch: $LASTEXITCODE"
git diff --stat
git checkout -q -- internal
$h = $env:USERPROFILE
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser backup-reader -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member backup-reader
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\backup-reader", $secret)
$uv = "$env:APPDATA\uv\uv.toml"; $pip = "$env:APPDATA\pip\pip.ini"; $npm = "$h\.npmrc"; $yarn = "$h\.yarnrc.yml"; $bun = "$h\.bunfig.toml"
$cargo = "$h\.cargo\config.toml"; $gem = "$h\.gemrc"
$all = $npm, $yarn, $bun, $uv, $pip, $cargo, $gem
function Reads {
  Remove-Item C:\t\read.txt -ErrorAction SilentlyContinue
  $text = ($all | ForEach-Object { "try { `$null = [IO.File]::ReadAllText('$_'); 'reads     $_' } catch { 'cannot    $_' }" }) -join "`n"
  $text | Set-Content C:\t\read.ps1
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\read.ps1 *> C:\t\read.txt'
  Get-Content C:\t\read.txt
}
function Show([string]$when) {
  "---- $when"
  foreach ($f in $all) {
    if (-not (Test-Path -LiteralPath $f)) { "$f  MISSING"; continue }
    $i = Get-Item $f -Force
    "$f  [$($i.Attributes)] streams: $((Get-Item $f -Stream * -Force).Stream -join ' ')"
    "    $((Get-Acl $f).Sddl)"
    icacls $f | Select-String 'Mandatory' | ForEach-Object { "    label: $($_.Line.Trim())" }
  }
  "second accounts view:"; Reads
}
foreach ($round in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') {
  "======== $(Split-Path -Leaf $round)"
  foreach ($f in $all) { Remove-Item $f -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null }
  icacls $h /remove backup-reader | Select-Object -Last 1
  "//registry.example.test/:_authToken=synthetic" | Set-Content $npm
  "# mine" | Set-Content $yarn
  "# mine" | Set-Content $bun
  "# mine" | Set-Content $uv
  "# mine" | Set-Content $pip
  "# mine" | Set-Content $cargo
  "# mine" | Set-Content $gem
  # the home folder lets one more account read, by inheritance
  icacls $h /grant 'backup-reader:(OI)(CI)RX' | Select-Object -Last 1
  icacls $pip /grant 'Users:R' | Select-Object -Last 1
  Add-Content -Path $yarn -Stream note -Value 'kept?'
  cipher /e $uv | Select-Object -Last 3; cipher /e $npm | Select-Object -Last 3
  compact /c $cargo | Select-Object -Last 2
  icacls $gem /setintegritylevel H | Select-Object -Last 1
  Show 'before'
  & $round apply 2>&1 | Select-String 'npmrc|yarnrc|bunfig|uv\.toml|pip\.ini|cargo|gemrc|encrypt|stream|^sch:' | ForEach-Object { $_.Line }
  "exit $LASTEXITCODE"
  Show 'after apply'
  "copies:"; Get-ChildItem $h, (Split-Path $uv), "$h\.cargo" -Force -File | Where-Object Name -like '*~' | ForEach-Object { "$($_.FullName) [$($_.Attributes)]" }
  & $round remove 2>&1 | Select-String 'npmrc|yarnrc|bunfig|uv\.toml|pip\.ini|cargo|gemrc|narrower|^sch:' | ForEach-Object { $_.Line }
  "exit $LASTEXITCODE"
  Show 'after remove'
  Get-ChildItem $h, (Split-Path $uv), (Split-Path $pip), "$h\.cargo" -Force -File | Where-Object Name -like '*~' | Remove-Item -Force
}
exit 0
