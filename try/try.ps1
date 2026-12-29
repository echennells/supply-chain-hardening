$ErrorActionPreference = 'Continue'
$bash = 'C:\Program Files\Git\bin\bash.exe'
"image: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version) $env:PROCESSOR_ARCHITECTURE"
"--- the step of the workflow, as for a tag"
$env:GITHUB_REF_TYPE = 'tag'; $env:GITHUB_REF_NAME = 'v3.0.0-rc.1'
& $bash --noprofile --norc -e -o pipefail try/build.sh; "exit $LASTEXITCODE"
Remove-Item -Recurse "$env:RUNNER_TEMP\sch"
"--- as for a branch"
$env:GITHUB_REF_TYPE = 'branch'; $env:GITHUB_REF_NAME = 'some/branch'
& $bash --noprofile --norc -e -o pipefail try/build.sh; "exit $LASTEXITCODE"
Remove-Item -Recurse "$env:RUNNER_TEMP\sch"
foreach ($t in 'v3.0.0', 'v2.2.0', 'v3.0.0-', 'v3.0.0-rc.1;echo x', 'v3.0-rc.1') {
  "--- tag $t"
  $env:GITHUB_REF_TYPE = 'tag'; $env:GITHUB_REF_NAME = $t
  & $bash --noprofile --norc -e -o pipefail try/build.sh; "exit $LASTEXITCODE"
}
"--- what the state of the checkout does to a build"
$url = 'https://github.com/echennells/supply-chain-hardening'
Set-Location $env:RUNNER_TEMP
git clone -q --branch v3/main --depth 1 $url shallow
git clone -q --branch v3/main $url full
Set-Location full
$env:CGO_ENABLED = '0'
"describe: $(git describe --tags)"
foreach ($d in 'shallow', 'full') {
  Set-Location "$env:RUNNER_TEMP\$d"
  go build -mod=readonly -trimpath -o ..\out\$d-stamped.exe ./cmd/sch
  go build -mod=readonly -trimpath -buildvcs=false -o ..\out\$d-plain.exe ./cmd/sch
}
Set-Location "$env:RUNNER_TEMP\full"; git tag v3.0.0-rc.1
go build -mod=readonly -trimpath -o ..\out\full-tagged-stamped.exe ./cmd/sch
go build -mod=readonly -trimpath -buildvcs=false -o ..\out\full-tagged-plain.exe ./cmd/sch
Set-Location "$env:RUNNER_TEMP\out"
Get-ChildItem *.exe | ForEach-Object { "$((Get-FileHash $_).Hash.Substring(0,16)) $($_.Name)" }
foreach ($e in 'shallow-stamped', 'full-stamped', 'full-tagged-stamped', 'full-plain') { "== $e"; go version -m ".\$e.exe" | Select-String 'mod|vcs|ldflags|GO|path'; & ".\$e.exe" version }
"--- actionlint"
Set-Location "$env:RUNNER_TEMP"
New-Item -ItemType Directory lint | Out-Null; Set-Location lint
$env:GOFLAGS = ''; $env:GOBIN = "$env:RUNNER_TEMP\lint"; $env:GOTOOLCHAIN = 'auto'
go install github.com/rhysd/actionlint/cmd/actionlint@latest 2>&1 | Select-Object -Last 3
.\actionlint.exe -version
.\actionlint.exe -verbose "$env:GITHUB_WORKSPACE\try\release-sch.yml" 2>&1 | Select-Object -Last 25; "actionlint exit $LASTEXITCODE"
"--- gh, without a login"
gh --version
$env:GH_TOKEN = ''; $env:GITHUB_TOKEN = ''
gh auth status
Set-Location $env:RUNNER_TEMP
$v = '2.83.2'; $f = "gh_${v}_windows_arm64.zip"
Invoke-WebRequest "https://github.com/cli/cli/releases/download/v$v/$f" -OutFile $f
Get-Item $f | ForEach-Object { "$($_.Name) $($_.Length)" }
"== verify"; gh attestation verify $f -R cli/cli; "exit $LASTEXITCODE"
"== another repository"; gh attestation verify $f -R echennells/supply-chain-hardening; "exit $LASTEXITCODE"
"== a file without one"; gh attestation verify C:\sch\sch.exe -R echennells/supply-chain-hardening; "exit $LASTEXITCODE"
"== download"; gh attestation download $f -R cli/cli; "exit $LASTEXITCODE"
exit 0
