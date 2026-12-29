$ErrorActionPreference = 'Continue'
"--- what the state of the checkout does to a build"
$url = 'https://github.com/echennells/supply-chain-hardening'
Set-Location $env:RUNNER_TEMP
git clone -q --branch windows/port --depth 1 $url shallow
git clone -q --branch windows/port $url full
git clone -q --branch windows/port $url tagged
git -C tagged tag v3.0.0-rc.1
Copy-Item -Recurse full nogit; Remove-Item -Recurse -Force nogit\.git
$env:CGO_ENABLED = '0'
"describe: $(git -C full describe --tags)"
New-Item -ItemType Directory out | Out-Null
foreach ($d in 'shallow', 'full', 'tagged', 'nogit') {
  Set-Location "$env:RUNNER_TEMP\$d"
  go build -mod=readonly -trimpath -o ..\out\$d-stamped.exe ./cmd/sch
  go build -mod=readonly -trimpath -buildvcs=false -o ..\out\$d-plain.exe ./cmd/sch
}
Set-Location "$env:RUNNER_TEMP\out"
Get-ChildItem *.exe | ForEach-Object { "$((Get-FileHash $_).Hash.Substring(0,16)) $($_.Name)" }
foreach ($e in 'shallow-stamped', 'full-stamped', 'tagged-stamped', 'nogit-stamped', 'full-plain') { "== $e"; go version -m ".\$e.exe" | Select-String "`tmod`t|vcs"; & ".\$e.exe" version }
"--- gh attestation verify, without a login"
$env:GITHUB_ACTIONS = ''; $env:CI = ''
$env:GH_TOKEN = ''; $env:GITHUB_TOKEN = ''
New-Item -ItemType Directory "$env:RUNNER_TEMP\gh" | Out-Null; Set-Location "$env:RUNNER_TEMP\gh"
$f = 'gh_2.83.2_windows_arm64.zip'
Invoke-WebRequest "https://github.com/cli/cli/releases/download/v2.83.2/$f" -OutFile $f
$h = (Get-FileHash $f).Hash.ToLower(); $h
"== verify"; gh attestation verify $f -R cli/cli; "exit $LASTEXITCODE"
"== the bundle from the public address"
$r = Invoke-RestMethod "https://api.github.com/repos/cli/cli/attestations/sha256:$h"
"attestations: $($r.attestations.Count)"
$r.attestations | ForEach-Object { $_.bundle | ConvertTo-Json -Depth 50 -Compress } | Where-Object { $_ -ne 'null' } | Set-Content bundle.jsonl
if (-not (Get-Item bundle.jsonl).Length) { "no bundle in the answer"; $r.attestations[0] | ConvertTo-Json -Depth 4 | ForEach-Object { $_.Substring(0, [Math]::Min(600, $_.Length)) } }
"== verify with the bundle"; gh attestation verify $f -R cli/cli --bundle bundle.jsonl; "exit $LASTEXITCODE"
"== verify with the bundle, other repository"; gh attestation verify $f -R echennells/supply-chain-hardening --bundle bundle.jsonl; "exit $LASTEXITCODE"
"== verify another file with the bundle"; gh attestation verify C:\sch\sch.exe -R cli/cli --bundle bundle.jsonl; "exit $LASTEXITCODE"
"== verify with a wrong tag"; gh attestation verify $f -R cli/cli --bundle bundle.jsonl --source-ref refs/tags/v2.83.1; "exit $LASTEXITCODE"
"--- the picture that gh and Windows give of a file's checksum"
$sums = "$h  $f`n$('0' * 64)  other.zip`n"; [IO.File]::WriteAllText("$PWD\SHA256SUMS", $sums)
(Get-FileHash $f).Hash; Select-String $f SHA256SUMS
exit 0
