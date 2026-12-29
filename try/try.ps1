$env:CGO_ENABLED = '0'; $env:GOOS = 'linux'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch ./cmd/sch
$env:GOOS = ''; $env:WSL_UTF8 = '1'
New-Item -ItemType Directory -Force C:\schwsl | Out-Null; Copy-Item C:\sch\sch C:\schwsl\sch
foreach ($f in 'try/diag.sh', 'tests/windows/wsl.sh') { (Get-Content -Raw $f) -replace "`r", '' | Set-Content -NoNewline "C:\schwsl\$(Split-Path -Leaf $f)" }
wsl.exe --install --no-launch -d Debian | Select-Object -Last 1
wsl.exe -d Debian -u root --cd '~' -e bash /mnt/c/schwsl/wsl.sh setup /mnt/c/schwsl
foreach ($round in 'without sch', 'with sch') {
  "=== $round"
  wsl.exe -d Debian -u ann --cd '~' -e bash /mnt/c/schwsl/diag.sh before
  if ($round -eq 'with sch') { wsl.exe -d Debian -u ann --cd '~' -e bash /mnt/c/schwsl/diag.sh apply } else { wsl.exe -d Debian -u ann -e cp /var/tmp/st/before /var/tmp/st/applied }
  wsl.exe --set-version Debian 1 | Select-Object -Last 1
  wsl.exe -d Debian -u ann --cd '~' -e bash /mnt/c/schwsl/diag.sh in1
  wsl.exe --set-version Debian 2 | Select-Object -Last 1
  wsl.exe -d Debian -u ann --cd '~' -e bash /mnt/c/schwsl/diag.sh back
}
