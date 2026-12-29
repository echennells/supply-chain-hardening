python -B try/weak2.py unlinkpath
go vet ./internal/safefs ./internal/sys ./cmd/sch
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\weak.exe ./cmd/sch
"build exit $LASTEXITCODE"
$t = Get-Content -Raw tests/windows/attack.py
$n = $t.Replace('for f in "config.toml", "keep.txt":', 'for f in "config.toml", "keep.txt", "cooldown.toml":')
if ($n -eq $t) { 'not replaced'; exit 3 }
Set-Content -NoNewline -Encoding utf8NoBOM tests/windows/attack.py $n
python -B tests/windows/attack.py C:\sch\weak.exe swaps-1
"exit $LASTEXITCODE"
