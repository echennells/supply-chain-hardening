$ErrorActionPreference = 'Continue'
$snappy = "$PWD\try\snappy.py"
$env:GITHUB_ACTIONS = ''; $env:CI = ''; $env:GH_TOKEN = ''; $env:GITHUB_TOKEN = ''
New-Item -ItemType Directory "$env:RUNNER_TEMP\gh" | Out-Null; Set-Location "$env:RUNNER_TEMP\gh"
$f = 'gh_2.83.2_windows_arm64.zip'
curl.exe -fsLO "https://github.com/cli/cli/releases/download/v2.83.2/$f"
$h = (Get-FileHash $f).Hash.ToLower()
$r = Invoke-RestMethod "https://api.github.com/repos/cli/cli/attestations/sha256:$h"
curl.exe -fsLo b.sn $r.attestations[0].bundle_url
python -B $snappy b.sn bundle.json; "bundle: $((Get-Item bundle.json).Length) bytes"
"== with the bundle"; gh attestation verify $f -R cli/cli --bundle bundle.json; "exit $LASTEXITCODE"
"== with the bundle, other repository"; gh attestation verify $f -R echennells/supply-chain-hardening --bundle bundle.json; "exit $LASTEXITCODE"
"== another file"; gh attestation verify C:\sch\sch.exe -R cli/cli --bundle bundle.json; "exit $LASTEXITCODE"
"== a wrong tag"; gh attestation verify $f -R cli/cli --bundle bundle.json --source-ref refs/tags/v2.83.1; "exit $LASTEXITCODE"
"== without the bundle"; gh attestation verify $f -R cli/cli; "exit $LASTEXITCODE"
exit 0
