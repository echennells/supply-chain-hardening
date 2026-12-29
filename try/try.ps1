# When does Windows make this folder in a profile, with no program of ours started?
$p = "$env:LOCALAPPDATA\PlaceholderTileLogoFolder"
"system up since $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('HH:mm:ss')), now $(Get-Date -Format HH:mm:ss)"
"there at the start: $(Test-Path $p)"
$end = (Get-Date).AddMinutes(10)
while ((Get-Date) -lt $end -and -not (Test-Path $p)) { Start-Sleep 5 }
"after waiting, $(Get-Date -Format HH:mm:ss): $(Test-Path $p)"
if (Test-Path $p) {
  $i = Get-Item -Force $p
  "made $($i.CreationTime.ToString('HH:mm:ss')), owner $((Get-Acl $p).Owner)"
  Get-ChildItem -Force -Recurse $p | Select-Object -First 5 | ForEach-Object { "  $($_.Name) $($_.CreationTime.ToString('HH:mm:ss'))" }
}
Get-ChildItem -Force $env:LOCALAPPDATA | Sort-Object CreationTime | Select-Object -Last 8 | ForEach-Object { "$($_.CreationTime.ToString('HH:mm:ss')) $($_.Name)" }
$global:LASTEXITCODE = 0
