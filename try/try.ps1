$env:PYTHONUTF8="1"
"== the scanner of this machine, as it comes"
try { Get-MpComputerStatus | Format-List AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, IoavProtectionEnabled, OnAccessProtectionEnabled } catch { "no status: $_" }
$p = Get-MpPreference
"exclusions: $($p.ExclusionPath -join ';')  realtime disabled: $($p.DisableRealtimeMonitoring)"
foreach ($e in $p.ExclusionPath) { Remove-MpPreference -ExclusionPath $e }
foreach ($e in $p.ExclusionProcess) { Remove-MpPreference -ExclusionProcess $e }
Set-MpPreference -DisableRealtimeMonitoring $false -DisableIOAVProtection $false -DisableBehaviorMonitoring $false -DisableScriptScanning $false
Start-Sleep 20
"== after switching it on"
Get-MpComputerStatus | Format-List AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, IoavProtectionEnabled, OnAccessProtectionEnabled
"exclusions now: $((Get-MpPreference).ExclusionPath -join ';')"
python -B try/loop.py 420
"== the change"
python -B try/patch.py
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch2\sch.exe ./cmd/sch
"built: $LASTEXITCODE"
go test ./internal/safefs ./internal/sys 2>&1 | Select-Object -Last 8
$env:SCH_TRACE = '1'
python -B try/holds.py C:\sch2\sch.exe
exit 0
