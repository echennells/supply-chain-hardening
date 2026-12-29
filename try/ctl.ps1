param([string]$Dir, [string]$Mnt, [string[]]$Arms, [int]$Cycles)
$env:WSL_UTF8 = '1'; $env:Path = "C:\Program Files\WSL;$env:Path"
$name = 'ctl'
wsl.exe --install --no-launch -d Debian --name $name | Select-Object -Last 1
wsl.exe -d $name -u root --cd '~' -e bash $Mnt/wsl.sh setup $Mnt | Select-Object -Last 1
$t = Get-Date
foreach ($c in 1..$Cycles) { foreach ($arm in $Arms) {
  if (((Get-Date) - $t).TotalMinutes -gt 13) { 'time is up'; break }
  "=== $c, $arm"
  wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh start $arm
  wsl.exe --set-version $name 1 | Out-Null
  wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh in1 $arm
  wsl.exe --set-version $name 2 | Out-Null
  wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh back $arm
} }
wsl.exe --unregister $name | Out-Null
