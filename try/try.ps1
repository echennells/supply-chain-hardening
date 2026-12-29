$ErrorActionPreference = 'Continue'
$snappy = "$PWD\try\snappy.py"
$env:GITHUB_ACTIONS = ''; $env:CI = ''; $env:GH_TOKEN = ''; $env:GITHUB_TOKEN = ''
$w = "$env:RUNNER_TEMP\g"; New-Item -ItemType Directory $w | Out-Null; Set-Location $w
$env:GH_CONFIG_DIR = "$w\conf"
$n = 0
$cases = foreach ($v in '2.108.0', '2.83.2') {
  $f = "gh_${v}_windows_arm64.zip"
  curl.exe -fsSLO "https://github.com/cli/cli/releases/download/v$v/$f"
  $r = Invoke-RestMethod "https://api.github.com/repos/cli/cli/attestations/sha256:$((Get-FileHash $f).Hash.ToLower())"
  foreach ($a in $r.attestations) {
    $n++; curl.exe -fsSLo "b$n.sn" $a.bundle_url; python -B $snappy "b$n.sn" "bundle$n.json"
    $b = Get-Content -Raw "bundle$n.json" | ConvertFrom-Json
    $s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b.dsseEnvelope.payload)) | ConvertFrom-Json
    Write-Host "bundle$n of ${f}: $($b.mediaType) $($s.predicateType) subjects $($s.subject.Count) tlog $($b.verificationMaterial.tlogEntries.Count) kind $($b.verificationMaterial.tlogEntries[0].kindVersion.version) timestamps $($b.verificationMaterial.timestampVerificationData.rfc3161Timestamps.Count)"
    if ($s.predicateType -like '*slsa.dev/provenance*') { [pscustomobject]@{ File = $f; Bundle = "bundle$n.json" } }
  }
}
foreach ($v in '2.49.0', '2.52.0', '2.54.0', '2.55.0', '2.56.0', '2.57.0', '2.62.0', '2.66.1', '2.67.0', '2.68.0', '2.70.0', '2.83.2', '2.108.0') {
  $z = "old_$v.zip"; curl.exe -fsSLo $z "https://github.com/cli/cli/releases/download/v$v/gh_${v}_windows_amd64.zip"
  Expand-Archive $z "$w\gh-$v" -Force; $g = (Get-ChildItem "$w\gh-$v" -Recurse -Filter gh.exe | Select-Object -First 1).FullName
  "######## $(& $g --version | Select-Object -First 1)"
  foreach ($c in $cases) {
    $o = & $g attestation verify $c.File -R cli/cli --bundle $c.Bundle 2>&1; $x = $LASTEXITCODE
    "quick start command   $($c.File): exit $x  $((($o | ForEach-Object { "$_" }) -join ' ') -replace '\s+', ' ')"
    $o = & $g attestation verify $c.File -R cli/cli --bundle $c.Bundle --signer-workflow cli/cli/.github/workflows/deployment.yml --source-ref refs/heads/trunk 2>&1; $x = $LASTEXITCODE
    $t = (($o | ForEach-Object { "$_" }) -join ' ') -replace '\s+', ' '
    "with workflow and ref $($c.File): exit $x  $($t.Substring(0, [Math]::Min(200, $t.Length)))"
  }
  Remove-Item $z; Remove-Item -Recurse "$w\gh-$v"
}
exit 0
