$ErrorActionPreference = 'Continue'
$tree = "$PWD"
$env:GITHUB_REF_TYPE = 'tag'; $env:GITHUB_REF_NAME = 'v3.0.0-rc.1'
& 'C:\Program Files\Git\bin\bash.exe' --noprofile --norc -e -o pipefail try/build.sh | Out-Null; "build exit $LASTEXITCODE"
$rel = "$env:RUNNER_TEMP\www\v3.0.0-rc.1"; New-Item -ItemType Directory $rel | Out-Null
Copy-Item "$env:RUNNER_TEMP\sch\*" $rel
$sums = Get-ChildItem $rel | Sort-Object Name | ForEach-Object { "$((Get-FileHash $_).Hash.ToLower())  $($_.Name)" }
[IO.File]::WriteAllText("$rel\SHA256SUMS", ($sums -join "`n") + "`n")
# A real attestation of another project: gh has to refuse it for sch.exe.
$f = 'gh_2.83.2_windows_arm64.zip'; curl.exe -fsLo "$env:RUNNER_TEMP\$f" "https://github.com/cli/cli/releases/download/v2.83.2/$f"
$r = Invoke-RestMethod "https://api.github.com/repos/cli/cli/attestations/sha256:$((Get-FileHash "$env:RUNNER_TEMP\$f").Hash.ToLower())"
curl.exe -fsLo "$env:RUNNER_TEMP\b.sn" $r.attestations[0].bundle_url
python -B try\snappy.py "$env:RUNNER_TEMP\b.sn" "$rel\attestation.json"
$web = Start-Process python -ArgumentList '-m', 'http.server', '8000', '--bind', '127.0.0.1', '--directory', "$env:RUNNER_TEMP\www" -PassThru -WindowStyle Hidden
Start-Sleep 2
$d = "$env:RUNNER_TEMP\steps"; New-Item -ItemType Directory $d | Out-Null
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
python -B try\steps.py docs\v3\windows.md $d $arch
$env:GITHUB_ACTIONS = ''; $env:CI = ''; $env:GH_TOKEN = ''; $env:GITHUB_TOKEN = ''
function State { Get-ChildItem $HOME, $env:APPDATA, $env:LOCALAPPDATA -Force -ErrorAction SilentlyContinue | ForEach-Object Name | Sort-Object
  foreach ($p in '.npmrc', '.yarnrc.yml', '.bunfig.toml', '.gemrc', '.cargo\config.toml', '.m2\settings.xml', '.config', '.gradle\init.d', 'AppData\Roaming\pip\pip.ini', 'AppData\Roaming\NuGet\NuGet.Config', 'AppData\Roaming\uv\uv.toml', 'AppData\Roaming\go\env') { "$p $(Test-Path "$HOME\$p") $((Get-FileHash "$HOME\$p" -ErrorAction SilentlyContinue).Hash)" } }
$before = State
foreach ($shell in 'powershell.exe', 'pwsh.exe') {
  "################ $shell"
  Set-Location $HOME
  "=== step 1 and 2"; & $shell -NoProfile -Command ". $d\step1.ps1; . $d\step2.ps1; 'gh exit ' + `$LASTEXITCODE; Get-ChildItem | Select-Object Name, Length | Format-Table | Out-String" 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 30
  Set-Location "$HOME\sch"
  "streams: $((Get-Item sch.exe -Stream *).Stream -join ' ')"
  "=== step 3"; & $shell -NoProfile -Command ". $d\step3.ps1; 'exit ' + `$LASTEXITCODE" 2>&1 | ForEach-Object { "$_" }
  Set-Location $HOME
  "=== step 4"; & $shell -NoProfile -Command ". $d\step4.ps1; 'exit ' + `$LASTEXITCODE" 2>&1 | ForEach-Object { "$_" }
  Set-Location "$HOME\sch"
  "=== step 5"; & $shell -NoProfile -Command ". $d\step5.ps1; 'exit ' + `$LASTEXITCODE" 2>&1 | ForEach-Object { "$_" }
  "=== a changed file"
  $b = [IO.File]::ReadAllBytes("$PWD\sch.exe"); $b[$b.Length - 1] = $b[$b.Length - 1] -bxor 1; [IO.File]::WriteAllBytes("$PWD\sch.exe", $b)

  & $shell -NoProfile -Command "`$url = 'http://127.0.0.1:8000/v3.0.0-rc.1'; . $d\step2.ps1; 'gh exit ' + `$LASTEXITCODE" 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match 'SUMS|exit|Error' }
  "=== a version that does not exist"
  Remove-Item sch.exe
  & $shell -NoProfile -Command "curl.exe -fL -o sch.exe 'http://127.0.0.1:8000/v9/sch-windows-amd64.exe'; 'exit ' + `$LASTEXITCODE; Test-Path sch.exe" 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 3
  Set-Location $HOME; Remove-Item -Recurse "$HOME\sch"
  "=== what is left"; $after = State; Compare-Object $before $after | Out-String
}
"################ the other two shells"
Copy-Item "$rel\sch-windows-$arch.exe" "$HOME\sch.exe"; Set-Location $HOME
cmd.exe /d /c ".\sch.exe version"; & 'C:\Program Files\Git\bin\bash.exe' -c './sch.exe version'
Stop-Process $web.Id
exit 0
