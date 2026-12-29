$env:CGO_ENABLED = '0'
$map = @{}
Get-ChildItem try\base -Filter *.txt | ForEach-Object { $map["$PWD\" + $_.Name.Replace('.txt', '').Replace('+', '\')] = $_.FullName }
@{ Replace = $map } | ConvertTo-Json | Set-Content C:\sch\overlay.json
New-Item -ItemType Directory C:\sch\before | Out-Null
go build -trimpath -overlay C:\sch\overlay.json -ldflags '-X main.version=v3-test' -o C:\sch\before\sch.exe ./cmd/sch
"build of the earlier one: $LASTEXITCODE"
python -B try\trial3.py C:\sch\before\sch.exe C:\sch\sch.exe
"trial3.py: $LASTEXITCODE"
