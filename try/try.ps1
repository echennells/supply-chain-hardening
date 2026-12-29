$env:CGO_ENABLED = '0'
$map = @{}
Get-ChildItem try\base -Filter *.txt | ForEach-Object { $map["$PWD\" + $_.Name.Replace('.txt', '').Replace('+', '\')] = $_.FullName }
@{ Replace = $map } | ConvertTo-Json | Set-Content C:\sch\overlay.json
go build -trimpath -overlay C:\sch\overlay.json -ldflags '-X main.version=v3-test' -o C:\sch\before.exe ./cmd/sch
"build of the earlier one: $LASTEXITCODE"
python -B try\trial.py C:\sch\before.exe C:\sch\sch.exe
"trial.py: $LASTEXITCODE"
