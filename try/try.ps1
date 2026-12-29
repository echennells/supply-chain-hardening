$env:PYTHONIOENCODING = 'utf-8'; $env:CGO_ENABLED = '0'
# The same sch, only slower between two changes in the registry.
Copy-Item -Recurse . C:\slow -Exclude .git
$f = 'C:\slow\cmd\sch\variables.go'; $t = Get-Content -Raw $f
$n = $t.Replace("func (vs *variables) change(s variableStep) error {`n", "func (vs *variables) change(s variableStep) error {`n`ttime.Sleep(40 * time.Millisecond)`n").Replace("`tif s.to == nil {`n`t`treturn nil`n`t}`n`treturn vs.store.Set(*s.to)", "`ttime.Sleep(40 * time.Millisecond)`n`tif s.to == nil {`n`t`treturn nil`n`t}`n`treturn vs.store.Set(*s.to)").Replace("`t`"strings`"`n", "`t`"strings`"`n`t`"time`"`n")
if ($n -eq $t) { 'not changed'; exit 1 }
[IO.File]::WriteAllText($f, $n); Push-Location C:\slow; go build -o C:\slow\sch.exe ./cmd/sch; Pop-Location
Get-Item C:\slow\sch.exe | Select-Object Length
python -B try/stop.py
