$env:CGO_ENABLED = '0'
$map = @{}
Get-ChildItem try\base -Filter *.txt | ForEach-Object { $map["$PWD\" + $_.Name.Replace('.txt', '').Replace('+', '\')] = $_.FullName }
@{ Replace = $map } | ConvertTo-Json | Set-Content C:\sch\overlay.json
New-Item -ItemType Directory C:\sch\before | Out-Null
go build -trimpath -overlay C:\sch\overlay.json -ldflags '-X main.version=v3-test' -o C:\sch\before\sch.exe ./cmd/sch
"build of the earlier one: $LASTEXITCODE"
'== the access list that TestGiven makes'
"$(whoami) $([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) TEMP=$env:TEMP"
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$d = "$env:TEMP\given1"; New-Item -ItemType Directory $d | Out-Null
icacls $d
icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls $d
icacls $d /grant "*${own}:RX"
icacls $d; (Get-Acl $d).Sddl
$d = "$env:TEMP\given2"; New-Item -ItemType Directory $d | Out-Null
icacls $d /inheritance:r; icacls $d
icacls $d /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${own}:RX"
icacls $d; (Get-Acl $d).Sddl
go test ./internal/sys -count=1 -run 'TestGiven' 2>&1 | Select-Object -Last 8
$env:TEMP = $env:TMP = 'C:\sch\temp'; New-Item -ItemType Directory C:\sch\temp | Out-Null
'== with another folder for temporary files'
icacls C:\sch\temp
go test ./internal/sys -count=1 -run 'TestGiven' 2>&1 | Select-Object -Last 8
$env:TEMP = $env:TMP = "$env:LOCALAPPDATA\Temp"
python -B try\trial4.py C:\sch\before\sch.exe C:\sch\sch.exe
"trial4.py: $LASTEXITCODE"
