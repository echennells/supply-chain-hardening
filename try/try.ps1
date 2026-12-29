# The quick starts of the guides, as written, with files built here; and mounts in WSL.
$env:WSL_UTF8 = '1'; $PSNativeCommandUseErrorActionPreference = $false
$rel = 'C:\rel'; New-Item -ItemType Directory -Force $rel | Out-Null
$env:CGO_ENABLED = '0'
foreach ($t in 'windows/amd64/.exe', 'linux/amd64/') {
  $os, $arch, $ext = $t -split '/'; $env:GOOS = $os; $env:GOARCH = $arch
  go build -trimpath -buildvcs=false -ldflags '-X main.version=v3.0.0-test.1' -o "$rel\sch-$os-$arch$ext" ./cmd/sch
}
$env:GOOS = $env:GOARCH = $null
$sums = Get-ChildItem $rel -Filter 'sch-*' | ForEach-Object { (Get-FileHash $_.FullName).Hash.ToLower() + '  ' + $_.Name }
[IO.File]::WriteAllText("$rel\SHA256SUMS", ($sums -join "`n") + "`n")
'=== quick start of windows.md'
$text = (Get-Content -Raw -Encoding utf8 docs/v3/windows.md) -split '### If Windows stops the file' | Select-Object -First 1
$blocks = [regex]::Matches($text, '(?s)```powershell\r?\n(.*?)```') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -notmatch 'attestation' }
"$($blocks.Count) blocks"
$n = 0
foreach ($b in $blocks) {
  $n++
  $code = '$url = "file:///C:/rel"; cd ~\sch -ErrorAction Ignore' + "`n" + ($b -replace '(?m)^\$url = .*$', '')
  Set-Content "C:\rel\b$n.ps1" $code -Encoding utf8
  "--- block $n"; $b
  # A new terminal has the variables of the account.
  $p = "foreach (`$n in [Environment]::GetEnvironmentVariables('User').GetEnumerator()) { if (`$n.Key -ne 'Path') { Set-Item ('env:' + `$n.Key) `$n.Value } }; . C:\rel\b$n.ps1; 'exit ' + `$LASTEXITCODE"
  powershell -NoProfile -ExecutionPolicy Bypass -Command $p 2>&1 | Out-String -Width 200
  if ($b -match 'exe apply') {
    '--- the files of the table'
    foreach ($f in '%USERPROFILE%\.npmrc', '%LOCALAPPDATA%\pnpm\config\config.yaml', '%LOCALAPPDATA%\pnpm\config\rc', '%USERPROFILE%\.yarnrc.yml', '%USERPROFILE%\.bunfig.toml', '%APPDATA%\pip\pip.ini', '%APPDATA%\uv\uv.toml', '%APPDATA%\pypoetry\config.toml', '%USERPROFILE%\.bundle\config', '%USERPROFILE%\.gemrc', '%USERPROFILE%\.cargo\config.toml', '%USERPROFILE%\.cargo\cooldown.toml', '%APPDATA%\Composer\config.json', '%APPDATA%\go\env', '%USERPROFILE%\.m2\settings.xml', '%USERPROFILE%\.gradle\init.d', '%APPDATA%\NuGet\NuGet.Config', '%USERPROFILE%\.config\supply-chain-hardening\record.json') { "$(Test-Path ([Environment]::ExpandEnvironmentVariables($f))) $f" }
    [Environment]::GetEnvironmentVariables('User').GetEnumerator() | Where-Object Key -match 'npm|poetry|cargo|composer' | Sort-Object Key | ForEach-Object { "$($_.Key) = $($_.Value)" }
  }
}
'=== scripts without an ending in PATH, and their lines with .exe'
foreach ($d in $env:PATH -split ';' | Where-Object { $_ } | Select-Object -Unique) {
  foreach ($t in 'npm', 'npx', 'pnpm', 'yarn', 'bun', 'deno', 'python3', 'pip', 'pip3', 'uv', 'poetry', 'bundle', 'cargo', 'go', 'composer', 'mvn', 'gradle', 'dotnet') {
    $f = Join-Path $d $t
    if (Test-Path -PathType Leaf $f) {
      $lines = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($f)[0..8191]) -split "`n"
      "$f | $($lines[0].Trim()) | " + (($lines | Where-Object { $_ -match '\.exe' -and $_ -notmatch '^\s*#' } | Select-Object -First 2) -join ' / ')
    }
  }
}
'=== WSL'
wsl.exe --install --no-launch -d Ubuntu-24.04 | Select-Object -Last 1
$sh = (Get-Content -Raw "$PSScriptRoot\in-wsl.sh") -replace "`r", ''; [IO.File]::WriteAllText("$rel\in-wsl.sh", $sh)
(Get-Content -Raw README.md) -replace "`r", '' | ForEach-Object { [IO.File]::WriteAllText("$rel\README.md", $_) }
wsl.exe -d Ubuntu-24.04 -u root --cd '~' -e bash /mnt/c/rel/in-wsl.sh setup
wsl.exe -d Ubuntu-24.04 -u ann --cd '~' -e bash -lc 'bash /mnt/c/rel/in-wsl.sh quick'
'--- wsl bash -lic "sch verify"'
wsl.exe -d Ubuntu-24.04 -u ann --cd 'C:\rel' bash -lic "sch verify" | Select-String 'npm|propagation|RESULT|exit'
wsl.exe -d Ubuntu-24.04 -u ann --cd '~' -e bash -lc 'bash /mnt/c/rel/in-wsl.sh links'
wsl.exe -d Ubuntu-24.04 -u root --cd '~' -e bash /mnt/c/rel/in-wsl.sh mounts
exit 0
