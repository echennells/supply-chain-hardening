$env:WSL_UTF8 = '1'
$PSNativeCommandUseErrorActionPreference = $false
function Say($t) { Write-Output "--- $t" }
Say 'the wsl.exe that is there'
Get-Command wsl.exe -All | ForEach-Object Source
wsl.exe --version
wsl.exe --status
wsl.exe -l -v
Get-ChildItem 'C:\Program Files\WSL' -ErrorAction SilentlyContinue | Select-Object Name, Length | Format-Table -AutoSize | Out-String -Width 160
(Get-CimInstance Win32_ComputerSystem).HypervisorPresent
(Get-CimInstance Win32_Processor | Select-Object -First 1 Name, VirtualizationFirmwareEnabled, VMMonitorModeExtensions, SecondLevelAddressTranslationExtensions | Format-List | Out-String)
Get-WindowsOptionalFeature -Online | Where-Object FeatureName -match 'Linux|VirtualMachinePlatform|Hyper-V' | Select-Object FeatureName, State | Format-Table -AutoSize | Out-String
Say 'what can be installed'
wsl.exe -l -o
foreach ($d in 'Ubuntu-24.04', 'Debian') {
  Say "install $d"
  $s = Get-Date
  wsl.exe --install --no-launch -d $d
  "exit code $LASTEXITCODE, $([int]((Get-Date) - $s).TotalSeconds) s"
}
wsl.exe -l -v
foreach ($d in 'Ubuntu-24.04', 'Debian') {
  Say "start $d"
  $s = Get-Date
  wsl.exe -d $d -u root -e sh -c 'uname -a; id; cat /etc/os-release | head -3; cat /etc/wsl.conf; ps -p 1 -o comm=; echo $PATH; mount | grep -E "drvfs|9p"; ls /etc/profile.d; env'
  "exit code $LASTEXITCODE, $([int]((Get-Date) - $s).TotalSeconds) s"
}
Say 'WSL 1'
wsl.exe --set-version Debian 1
"exit code $LASTEXITCODE"
wsl.exe -l -v
wsl.exe -d Debian -u root -e sh -c 'uname -a; id; mount | grep -E "drvfs|9p"'
"exit code $LASTEXITCODE"
