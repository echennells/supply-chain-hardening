$ErrorActionPreference = 'Continue'
$snappy = "$PWD\try\snappy.py"
$env:GITHUB_ACTIONS = ''; $env:CI = ''; $env:GH_TOKEN = ''; $env:GITHUB_TOKEN = ''
$w = "$env:RUNNER_TEMP\g"; New-Item -ItemType Directory $w | Out-Null; Set-Location $w
$env:GH_CONFIG_DIR = "$w\conf"
gh --version
# A file of the newest gh release and its attestation, and one of an older release
$n = 0
$cases = foreach ($v in '2.108.0', '2.83.2') {
  $f = "gh_${v}_windows_arm64.zip"
  curl.exe -fsSLO "https://github.com/cli/cli/releases/download/v$v/$f"
  $r = Invoke-RestMethod "https://api.github.com/repos/cli/cli/attestations/sha256:$((Get-FileHash $f).Hash.ToLower())"
  $n++; curl.exe -fsSLo "b$n.sn" $r.attestations[0].bundle_url; python -B $snappy "b$n.sn" "bundle$n.json"
  [pscustomobject]@{ File = $f; Bundle = "bundle$n.json" }
}
$cases | Format-Table | Out-String
foreach ($v in '2.49.0', '2.49.2', '2.50.0', '2.52.0', '2.54.0', '2.56.0', '2.58.0', '2.60.0', '2.62.0', '2.64.0', '2.65.0', '2.66.0', '2.67.0', '2.68.0', '2.70.0', '2.75.0', '2.80.0', '2.108.0') {
  $z = "old_$v.zip"; curl.exe -fsSLo $z "https://github.com/cli/cli/releases/download/v$v/gh_${v}_windows_amd64.zip"
  Expand-Archive $z "$w\gh-$v" -Force; $g = (Get-ChildItem "$w\gh-$v" -Recurse -Filter gh.exe | Select-Object -First 1).FullName
  "######## $(& $g --version | Select-Object -First 1)"
  foreach ($c in $cases) {
    "== quick start command, $($c.File)"
    $o = & $g attestation verify $c.File -R cli/cli --bundle $c.Bundle 2>&1; $x = $LASTEXITCODE
    "exit $x"; $o | ForEach-Object { "   $_" } | Select-Object -First 8
  }
  "== with --signer-workflow and --source-ref"
  $c = $cases[0]
  $o = & $g attestation verify $c.File -R cli/cli --bundle $c.Bundle --signer-workflow cli/cli/.github/workflows/deployment.yml --source-ref refs/heads/trunk 2>&1; $x = $LASTEXITCODE
  "exit $x"; $o | ForEach-Object { "   $_" } | Select-Object -First 3
  Remove-Item $z; Remove-Item -Recurse "$w\gh-$v"
}
"######## a second download of the quick start"
$www = "$w\www"; foreach ($t in 'v3.0.0-rc.1', 'v3.0.0-rc.2') { New-Item -ItemType Directory "$www\$t" | Out-Null; Copy-Item C:\sch\sch.exe "$www\$t\sch-windows-amd64.exe"; [IO.File]::AppendAllText("$www\$t\sch-windows-amd64.exe", $t); [IO.File]::WriteAllText("$www\$t\SHA256SUMS", "$((Get-FileHash "$www\$t\sch-windows-amd64.exe").Hash.ToLower())  sch-windows-amd64.exe`n") }
$web = Start-Process python -ArgumentList '-m', 'http.server', '8000', '--bind', '127.0.0.1', '--directory', $www -PassThru -WindowStyle Hidden; Start-Sleep 2
foreach ($shell in 'powershell.exe', 'pwsh.exe') { foreach ($t in 'v3.0.0-rc.1', 'v3.0.0-rc.2', 'v3.0.0-rc.9') {
  "==== $shell $t"
  Set-Location $HOME
  & $shell -NoProfile -Command "mkdir ~\sch; cd ~\sch; `$url = 'http://127.0.0.1:8000/$t'; curl.exe -fL -o sch.exe `"`$url/sch-windows-amd64.exe`"; curl.exe -fL -o SHA256SUMS `"`$url/SHA256SUMS`"; Select-String (Get-FileHash sch.exe).Hash SHA256SUMS; 'in: ' + (Get-Location)" 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -notmatch '^\s*$|Total|Dload|^\s*\d+ ' }
  "end of the file: $([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$HOME\sch\sch.exe")[-11..-1]))"
}; Remove-Item -Recurse "$HOME\sch" }
Stop-Process $web.Id
exit 0
