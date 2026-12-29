$env:PATH = $env:PATH
function V { C:\sch\sch.exe verify --json | python -c "import json,sys; print([(r['status'],r['detail']) for r in json.load(sys.stdin)['rows'] if r['protection']=='env layer propagation'])" }
function N { python -B -c "import sys; sys.path.insert(0,'tests/windows'); import account; print(len(account.of_sch(account.new_session())), 'variables')" }
'== --home-only first'; C:\sch\sch.exe apply --home-only | Select-String 'variable|refused|^sch|note: Prog'; N; V
'== then all'; C:\sch\sch.exe apply | Select-String 'variable|refused|^sch'; N; V
'== then --home-only'; C:\sch\sch.exe apply --home-only 2>&1 | Select-String 'variable|refused|^sch'; N; V
'== remove --home-only'; C:\sch\sch.exe remove --home-only 2>&1| Select-String 'variable|refused|^sch'; N; V
'== all, then --env-layer=false, twice'; C:\sch\sch.exe apply | Select-Object -Last 2; C:\sch\sch.exe apply --env-layer=false | Select-String 'variable|refused|^sch'; C:\sch\sch.exe apply --env-layer=false | Select-String 'variable|refused|^sch'; N; V
'== no record: a second account file only'; C:\sch\sch.exe remove | Select-Object -Last 2; V
'== --podman'; C:\sch\sch.exe apply --podman --dry-run | Select-Object -Last 3
'== help'; C:\sch\sch.exe apply --help 2>&1 | Select-String -Context 1 'env-layer|variables'
