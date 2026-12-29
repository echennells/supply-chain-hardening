$ErrorActionPreference = 'Continue'
"image: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version) $env:PROCESSOR_ARCHITECTURE"
$ex = "$env:windir\schemas\CodeIntegrity\ExamplePolicies"
Get-ChildItem $ex | ForEach-Object Name
$src = "$ex\SmartAppControl.xml"
if (-not (Test-Path $src)) { "no example of Smart App Control here"; $src = "$ex\DefaultWindows_Enforced.xml" }
"from: $src"
[xml]$x = Get-Content $src; $x.SiPolicy.Rules.Rule | ForEach-Object { "option: $($_.Option)" }
Copy-Item C:\sch\sch.exe "$env:USERPROFILE\sch.exe"; $s = "$env:USERPROFILE\sch.exe"
appidtel.exe start; "appidtel $LASTEXITCODE"
function Policy($name, $audit) {
  $p = "$env:RUNNER_TEMP\$name.xml"; Copy-Item $src $p -Force
  Set-CIPolicyIdInfo -FilePath $p -PolicyName $name -ResetPolicyID | Out-Null
  foreach ($o in 14, 6) { Set-RuleOption -FilePath $p -Option $o } # reputation in the cloud, a policy without a signature
  [xml]$y = Get-Content $p
  $y.SiPolicy.Rules.Rule | Where-Object { $_.Option -match 'Conditional Windows Lockdown' } | ForEach-Object { $_.ParentNode.RemoveChild($_) | Out-Null }
  $y.Save($p)
  if ($audit) { Set-RuleOption -FilePath $p -Option 3 } else { Set-RuleOption -FilePath $p -Option 3 -Delete }
  $id = ([xml](Get-Content $p)).SiPolicy.PolicyID
  ConvertFrom-CIPolicy -XmlFilePath $p -BinaryFilePath "$env:RUNNER_TEMP\$id.cip" | Out-Null
  citool.exe --update-policy "$env:RUNNER_TEMP\$id.cip" -json | Out-String | ForEach-Object Trim
  "$name is $id"
}
function Events($since) {
  Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; StartTime = $since } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'sch' } | Select-Object -First 4 | ForEach-Object { "event $($_.Id): $($_.Message -replace '\s+', ' ')" }
}
"--- audit"
Policy 'trial-audit' $true
$t = Get-Date; Start-Sleep 5
& $s version; "exit $LASTEXITCODE"; Start-Sleep 5; Events $t
"--- enforced"
Policy 'trial-enforced' $false
$t = Get-Date; Start-Sleep 5
"== pwsh"; & $s version; "exit $LASTEXITCODE"
"== cmd"; cmd.exe /d /c "$s version"; "exit $LASTEXITCODE"
"== powershell 5"; powershell.exe -NoProfile -Command "& '$s' version"; "exit $LASTEXITCODE"
"== with the mark of the web"
Set-Content -Path $s -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://github.com/"
& $s version; "exit $LASTEXITCODE"
"== signed programs still start"; git --version; node --version
Start-Sleep 5; Events $t
exit 0
