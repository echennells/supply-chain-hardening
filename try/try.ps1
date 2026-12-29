$env:WSL_UTF8 = '1'
$env:GOOS = 'linux'; $env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o try/sch-linux ./cmd/sch; $env:GOOS = ''
wsl.exe --install --no-launch -d Debian | Select-Object -Last 1
$t = '/mnt/' + (Get-Location).Path.Substring(0, 1).ToLower() + (Get-Location).Path.Substring(2).Replace('\', '/')
(Get-Content -Raw try/linux.sh).Replace("`r`n", "`n") | Set-Content -NoNewline -Encoding utf8NoBOM try/linux.lf.sh
wsl.exe -d Debian -u root -e bash "$t/try/linux.lf.sh" $t
