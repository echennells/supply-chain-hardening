# Builds the version before beside the one of the tree.
$env:CGO_ENABLED = '0'
robocopy . C:\old /E /XD .git try /NFL /NDL /NJH /NJS | Out-Null
Get-ChildItem try\old -Recurse -Filter *.txt | ForEach-Object {
  $rel = $_.FullName.Substring((Resolve-Path try\old).Path.Length + 1) -replace '\.txt$', ''
  Copy-Item $_.FullName (Join-Path C:\old $rel) -Force
}
Push-Location C:\old
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\schold\sch.exe ./cmd/sch
Pop-Location
Get-FileHash C:\sch\sch.exe, C:\schold\sch.exe | ForEach-Object { "$($_.Hash.Substring(0,12)) $($_.Path)" }
