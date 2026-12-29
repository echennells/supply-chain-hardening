$ErrorActionPreference = 'Continue'
$src = "$env:windir\schemas\CodeIntegrity\ExamplePolicies\SmartAppControl.xml"
$s = "$env:USERPROFILE\sch.exe"; Copy-Item C:\sch\sch.exe $s
Copy-Item $s "$env:USERPROFILE\sch-marked.exe"
Set-Content -Path "$env:USERPROFILE\sch-marked.exe" -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://github.com/"
appidtel.exe start; "appidtel $LASTEXITCODE"
$p = "$env:RUNNER_TEMP\p.xml"; Copy-Item $src $p -Force
Set-CIPolicyIdInfo -FilePath $p -PolicyName 'trial' -ResetPolicyID | Out-Null
foreach ($o in 14, 6) { Set-RuleOption -FilePath $p -Option $o }
[xml]$y = Get-Content $p
$y.SiPolicy.Rules.Rule | Where-Object { $_.Option -match 'Conditional Windows Lockdown' } | ForEach-Object { $_.ParentNode.RemoveChild($_) | Out-Null }
$y.Save($p); Set-RuleOption -FilePath $p -Option 3 -Delete
$id = ([xml](Get-Content $p)).SiPolicy.PolicyID
ConvertFrom-CIPolicy -XmlFilePath $p -BinaryFilePath "$env:RUNNER_TEMP\$id.cip" | Out-Null
$bash = 'C:\Program Files\Git\bin\bash.exe'
"== before: $(& $s version)"
$t = Get-Date
citool.exe --update-policy "$env:RUNNER_TEMP\$id.cip" -json | Out-String | ForEach-Object Trim
Start-Sleep 5
function One($what, [scriptblock]$b) { $o = try { & $b 2>&1 | ForEach-Object { "$_" } } catch { "$_" }; "== ${what}: $((($o -join ' ') -replace '\s+', ' ')) [exit $LASTEXITCODE]" }
One 'signed: git' { & 'C:\Program Files\Git\cmd\git.exe' --version }
One 'signed: node' { node --version }
One 'unsigned, pwsh' { & $s version }
One 'unsigned, Git Bash' { & $bash -c '~/sch.exe version; echo "code $?"' }
One 'unsigned, cmd' { cmd.exe /d /c "$s version" }
"== events"
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; StartTime = $t; Id = 3077 } -ErrorAction SilentlyContinue | ForEach-Object { $m = $_.Message -replace '\s+', ' '; $m.Substring(0, [Math]::Min(230, $m.Length)) } | Select-Object -First 8
"== the marked file, 30 seconds at most"
$j = Start-ThreadJob { & "$env:USERPROFILE\sch-marked.exe" version 2>&1 | ForEach-Object { "$_" } }
"returned: $([bool](Wait-Job $j -Timeout 30))"; Receive-Job $j 2>&1 | ForEach-Object { "$_" }
citool.exe --remove-policy $id -json | Out-String | ForEach-Object Trim
exit 0
