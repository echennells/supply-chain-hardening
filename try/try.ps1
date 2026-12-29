$env:PYTHONUTF8="1"
"== this machine"
(Get-CimInstance Win32_OperatingSystem).Caption
Get-Service WSearch, WinDefend -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType
$p = Get-MpPreference
"exclusions: $($p.ExclusionPath -join ';')  realtime disabled: $($p.DisableRealtimeMonitoring)"
foreach ($e in $p.ExclusionPath) { Remove-MpPreference -ExclusionPath $e }
Set-MpPreference -DisableRealtimeMonitoring $false -DisableIOAVProtection $false -DisableBehaviorMonitoring $false -DisableScriptScanning $false
Set-Service WSearch -StartupType Automatic -ErrorAction SilentlyContinue
Start-Service WSearch -ErrorAction SilentlyContinue
Start-Sleep 30
"== after"
Get-MpComputerStatus | Format-List AMServiceEnabled, RealTimeProtectionEnabled, OnAccessProtectionEnabled
Get-Service WSearch -ErrorAction SilentlyContinue | Format-Table Name, Status
python -B try/loop.py 420
exit 0
