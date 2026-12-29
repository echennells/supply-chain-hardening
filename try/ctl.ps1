param([string]$Dir, [string]$Mnt, [string]$Prefix)
$env:WSL_UTF8 = '1'; $env:Path = "C:\Program Files\WSL;$env:Path"
foreach ($name in "${Prefix}no", "${Prefix}sch") {
  wsl.exe --install --no-launch -d Debian --name $name | Select-Object -Last 1
  wsl.exe -d $name -u root --cd '~' -e bash $Mnt/wsl.sh setup $Mnt | Select-Object -Last 1
  foreach ($round in 1..4) {
    "=== $name, round $round"
    wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh before
    if ($name -like '*sch') { wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh apply } else { wsl.exe -d $name -u ann -e cp /var/tmp/st/before /var/tmp/st/applied }
    wsl.exe --set-version $name 1 | Out-Null
    wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh in1
    wsl.exe --set-version $name 2 | Out-Null
    wsl.exe -d $name -u ann --cd '~' -e bash $Mnt/diag.sh back
  }
  wsl.exe --unregister $name | Out-Null
}
