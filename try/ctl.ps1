param([string]$Dir, [string]$Mnt, [string[]]$Arms)
$env:WSL_UTF8 = '1'; $env:Path = "C:\Program Files\WSL;$env:Path"
$t = Get-Date; $n = 0
while (((Get-Date) - $t).TotalMinutes -lt 13.5) {
  $arm = $Arms[$n % $Arms.Count]; $n++; $name = "c$n"
  wsl.exe --install --no-launch -d Debian --name $name | Out-Null
  wsl.exe -d $name -u root --cd '~' -e bash $Mnt/wsl.sh setup $Mnt | Out-Null
  "=== $n, $arm"
  wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh start $arm $Mnt
  wsl.exe --set-version $name 1 | Out-Null
  wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh in1 $arm $Mnt
  wsl.exe --export $name "$Dir\export.tar" | Out-Null
  wsl.exe --set-version $name 2
  wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh back $arm $Mnt
  wsl.exe --unregister $name | Out-Null
}
Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object RealTimeProtectionEnabled | Out-String
