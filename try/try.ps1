$ErrorActionPreference = 'Continue'
Write-Output '=== trial starts'
$sch = 'C:\sch\sch.exe'
function Show($label) { Write-Output "--- $label"; & $sch @args 2>&1 | Select-Object -Last 3 | ForEach-Object { "$_" }; Write-Output "exit $LASTEXITCODE" }
Show 'preflight --wrappers' preflight --wrappers
Show 'preflight --intel=sfw' preflight --intel=sfw
Show 'preflight --home-only --wrappers --intel=none' preflight --home-only --wrappers --intel=none
Show 'preflight --agent-host' preflight --agent-host
Show 'exec' exec -- cmd /c echo started
Show 'apply --agent-host without its variables' apply --agent-host --python-safe-path=false --uv-exclude-newer-env=false
Write-Output "wrapper folder: $(Test-Path $HOME\.sch)"
Get-ChildItem -Recurse -Force $env:APPDATA,$env:LOCALAPPDATA,$HOME\.config -Filter record.json -ErrorAction SilentlyContinue | Where-Object FullName -Match 'supply-chain' | ForEach-Object { $_.FullName -replace [regex]::Escape($HOME),'~'; (Get-Content $_.FullName -Raw | ConvertFrom-Json).intent | ConvertTo-Json -Compress }
& $sch verify 2>&1 | Select-String 'wrapper' | ForEach-Object { "$_" }
New-Item -ItemType Directory -Force "$HOME\.sch\bin" | Out-Null
Copy-Item $sch "$HOME\.sch\bin\cargo.exe"
$env:PATH = "$HOME\.sch\bin;$env:PATH"
cmd /c "cargo --version" 2>&1 | ForEach-Object { "$_" }; "exit $LASTEXITCODE"
& "$HOME\.sch\bin\cargo.exe" --version 2>&1 | ForEach-Object { "$_" }; "exit $LASTEXITCODE"
& $sch verify 2>&1 | Select-String 'wrapper|cargo' | ForEach-Object { "$_" }
Show 'exec with that folder' exec -- cmd /c echo started
Remove-Item -Recurse "$HOME\.sch"
Show 'remove' remove
