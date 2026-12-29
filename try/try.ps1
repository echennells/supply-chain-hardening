$ErrorActionPreference = 'Continue'
$env:GITHUB_REF_TYPE = 'tag'; $env:GITHUB_REF_NAME = 'v3.0.0-rc.1'
& 'C:\Program Files\Git\bin\bash.exe' --noprofile --norc -e -o pipefail try/build.sh; "exit $LASTEXITCODE"
$a = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
Copy-Item "$env:RUNNER_TEMP\sch\sch-windows-$a.exe" "$HOME\sch-windows-$a (1).exe"
Set-Location $HOME; & ".\sch-windows-$a (1).exe" version; "exit $LASTEXITCODE"
New-Item -ItemType Directory "$env:RUNNER_TEMP\lint" | Out-Null; Set-Location "$env:RUNNER_TEMP\lint"
$env:GOFLAGS = ''; $env:GOBIN = "$PWD"; $env:GOTOOLCHAIN = 'auto'
go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 2>&1 | Out-Null
.\actionlint.exe "$env:GITHUB_WORKSPACE\try\release-sch.yml" "$env:GITHUB_WORKSPACE\try\release.yml"; "actionlint exit $LASTEXITCODE"
exit 0
