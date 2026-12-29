$ErrorActionPreference = 'Continue'
$setup = "$env:TEMP\code-setup.exe"
curl.exe -sSL -o $setup 'https://update.code.visualstudio.com/latest/win32-x64-user/stable'
"setup: $((Get-Item $setup).Length) bytes, signature $((Get-AuthenticodeSignature $setup).Status)"
Start-Process $setup -ArgumentList '/VERYSILENT', '/NORESTART', '/SUPPRESSMSGBOXES', '/MERGETASKS=!runcode,addtopath' -Wait
$root = "$env:LOCALAPPDATA\Programs\Microsoft VS Code"
Get-ChildItem $root | Select-Object -ExpandProperty Name
"askpass files:"; Get-ChildItem $root -Recurse -Filter 'askpass*' | ForEach-Object { "$($_.FullName) $($_.Length)" }
$text = Get-ChildItem $root -Recurse -Filter 'askpass.sh' | Select-Object -First 1
if ($text) { "--- text of askpass.sh"; Get-Content -Raw $text.FullName; "--- crlf: $((Get-Content -Raw $text.FullName).Contains("`r"))" }
C:\sch\sch.exe apply | Select-Object -Last 1
$user = "$env:APPDATA\Code\User"; New-Item -ItemType Directory -Force $user | Out-Null
'{"task.allowAutomaticTasks":"on","security.workspace.trust.enabled":false,"telemetry.telemetryLevel":"off","update.mode":"none","workbench.startupEditor":"none","chat.disableAIFeatures":true}' | Set-Content "$user\settings.json"
$w = "$HOME\w"; New-Item -ItemType Directory -Force "$w\.vscode" | Out-Null
git -C $w init -q
@'
Get-ChildItem env: | ForEach-Object { "$($_.Name)=$($_.Value)" } | Set-Content "$HOME\inside.txt"
& C:\sch\sch.exe verify *> "$HOME\inside-verify.txt"
'done' | Set-Content "$HOME\inside-done.txt"
'@ | Set-Content "$HOME\inside.ps1"
'{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"powershell -NoProfile -ExecutionPolicy Bypass -File \"${userHome}\\inside.ps1\"","runOptions":{"runOn":"folderOpen"},"presentation":{"reveal":"always"}}]}' | Set-Content "$w\.vscode\tasks.json"
# What a window has that a person opens.
$keep = '^(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|DriverData|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir|HOME)$'
Get-ChildItem env: | Where-Object Name -notmatch $keep | ForEach-Object { Remove-Item "env:$($_.Name)" }
$before = @{}; Get-ChildItem env: | ForEach-Object { $before[$_.Name] = $_.Value }
"--- verify before"; C:\sch\sch.exe verify 2>&1 | Select-String '^(OK|WEAK|GAP)' | ForEach-Object { "$_".Substring(0, [Math]::Min(150, "$_".Length)) }
Start-Process "$root\Code.exe" -ArgumentList '--disable-gpu', '--skip-welcome', '--skip-release-notes', "`"$w`""
foreach ($i in 1..60) { if (Test-Path "$HOME\inside-done.txt") { break }; Start-Sleep 2 }
"waited $($i * 2) s; done: $(Test-Path "$HOME\inside-done.txt")"
"--- new or changed in its terminal"
if (Test-Path "$HOME\inside.txt") { Get-Content "$HOME\inside.txt" | Where-Object { $n, $v = $_ -split '=', 2; $before[$n] -cne $v } | ForEach-Object { $_ -replace '(TOKEN[^=]*=).*', '$1(left out)' } }
"--- verify inside"; Get-Content "$HOME\inside-verify.txt" -ErrorAction SilentlyContinue | Select-Object -First 80
