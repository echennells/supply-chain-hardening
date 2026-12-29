$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\old\sch.exe ./cmd/sch
Copy-Item try/tree/* . -Recurse -Force
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\new\sch.exe ./cmd/sch
C:\new\sch.exe apply | Out-Null
$plain = $env:PATH
foreach ($case in 'plain', 'quoted', 'long') {
  $env:PATH = $plain
  if ($case -eq 'quoted') { $env:PATH = '"C:\Windows\System32";"C:\Windows";' + $plain }
  if ($case -eq 'long') { $env:PATH = ((1..300 | % { "C:\none$_" }) -join ';') + ';' + $plain }
  $t = @{ old = @(); new = @() }
  C:\old\sch.exe verify | Out-Null
  foreach ($i in 1..12) { foreach ($w in 'old', 'new') { $t[$w] += (Measure-Command { & "C:\$w\sch.exe" verify | Out-Null }).TotalSeconds } }
  foreach ($w in 'old', 'new') { $s = $t[$w] | Sort-Object; "{0,-7} {1}: median {2:n2} s, least {3:n2}, most {4:n2}" -f $case, $w, (($s[5] + $s[6]) / 2), $s[0], $s[11] }
}
