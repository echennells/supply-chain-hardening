# Does a folder Mozilla appear in the profile without sch?
"boot: $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime), now: $(Get-Date)"
$d = "$env:APPDATA\Mozilla", "$env:LOCALAPPDATA\Mozilla"
"at the start: $($d | ForEach-Object { Test-Path $_ })"
for ($i = 0; $i -lt 48; $i++) {
  if (Test-Path $d[0]) { break }
  Start-Sleep 10
}
"after $($i * 10) s: $($d | ForEach-Object { Test-Path $_ })"
Get-ChildItem $d -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 10 CreationTime, FullName | Format-Table -AutoSize | Out-String -Width 200
Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'firefox|helper|default-browser|pingsender|crash' } | Select-Object CreationDate, ProcessId, ParentProcessId, CommandLine | Format-List | Out-String -Width 300
Get-ScheduledTask | Where-Object TaskName -match 'Firefox|Mozilla' | ForEach-Object { $i = $_ | Get-ScheduledTaskInfo; "$($_.TaskPath)$($_.TaskName) $($_.Principal.UserId) last: $($i.LastRunTime) next: $($i.NextRunTime)" }
