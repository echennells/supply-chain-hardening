# The six programs of sch, built on Windows, and their hashes.
$env:CGO_ENABLED = '0'; $env:GOTOOLCHAIN = 'local'
go version
git config --get core.autocrlf
foreach ($t in 'linux/amd64','linux/arm64','darwin/amd64','darwin/arm64','windows/amd64','windows/arm64') {
  $os, $arch = $t -split '/'
  $ext = if ($os -eq 'windows') { '.exe' } else { '' }
  $env:GOOS = $os; $env:GOARCH = $arch
  go build -mod=readonly -trimpath -buildvcs=false -ldflags '-X main.version=v3.0.0-rc.1' -o "C:\six\sch-$os-$arch$ext" ./cmd/sch
  if ($LASTEXITCODE) { "build of $t failed"; exit 1 }
}
Get-ChildItem C:\six | ForEach-Object { (Get-FileHash $_.FullName).Hash.ToLower() + '  ' + $_.Name }
C:\six\sch-windows-amd64.exe version
