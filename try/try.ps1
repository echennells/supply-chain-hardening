$env:GOFLAGS = '-mod=readonly'
"== with the repair"
go test ./internal/probe ./internal/safefs ./internal/sys ./internal/trust 2>&1
"== without it"
$f = 'internal/probe/probe.go'
$t = [IO.File]::ReadAllText("$PWD\$f")
$old = "	if onWindows {`n		for _, dir := range []string{filepath.Dir(p)"
if (-not $t.Contains($old)) { 'not found'; exit 1 }
[IO.File]::WriteAllText("$PWD\$f", $t.Replace($old, $old.Replace('if onWindows', 'if false && onWindows')))
go test ./internal/probe 2>&1
"exit $LASTEXITCODE (1 is right here)"
