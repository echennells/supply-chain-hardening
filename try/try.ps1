Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
$f = "internal/sys/sys_windows.go"; $good = [IO.File]::ReadAllText($f)
foreach ($c in @(@("|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES)", "|windows.WRITE_DAC)"), @("Mode: S_IFLNK | 0o755", "Mode: S_IFLNK | JunctionBit | 0o755"), @("	return text`n}", "	if !dir { text += \"(A;;FRFX;;;BU)\" }`n	return text`n}"))) {
  if (-not $good.Contains($c[0])) { "NOT FOUND: " + $c[0]; continue }
  [IO.File]::WriteAllText($f, $good.Replace($c[0], $c[1])); "== without: " + $c[0].Substring(0, 20)
  go test -count=1 ./internal/sys ./internal/trust 2>&1 | Select-String "^ok|^FAIL|_test.go|cannot|syntax" | Select-Object -First 8
}
[IO.File]::WriteAllText($f, $good)
