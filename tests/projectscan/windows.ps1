# On a disposable NTFS volume, copy this script beside the two test binaries
# in a fresh folder. Run it with powershell.exe -NoProfile -File windows.ps1.
# Leave the generated examples and logs in that folder for inspection.
$base = $PSScriptRoot
foreach ($entry in 'tmp','root','target','done','results.txt','gotests.txt') {
    if (Test-Path -LiteralPath (Join-Path $base $entry)) {
        throw 'Choose a fresh scratch folder for these checks.'
    }
}
$ErrorActionPreference='Stop'
function Check-Test($ok, $name) {
    if (!$ok) {throw "failed $name"}
    Add-Content -LiteralPath "$base\results.txt" -Value "pass $name"
}
try {
    Set-Location -LiteralPath $base
    $env:TEMP = "$base\tmp"
    $env:TMP = $env:TEMP
    New-Item -Type Directory $env:TEMP | Out-Null
    [System.Security.Principal.WindowsIdentity]::GetCurrent().Name | Set-Content -LiteralPath "$base\results.txt"
    & .\projectscan.test.exe '-test.v' *> "$base\gotests.txt"
    $code=$LASTEXITCODE
    if ($code -ne 0) {
        Select-String -LiteralPath "$base\gotests.txt" -Pattern '--- FAIL','_test\.go:','^panic' | Select-Object -First 40 | ForEach-Object {$_.Line}
    }
    Check-Test ($code -eq 0) 'Go scanner tests'
    New-Item -ItemType Directory -Path root,target | Out-Null
    Set-Content -Encoding ASCII root\Package.json '{"scripts":{"dev":"node init"},"SCRIPTS":null}'
    Set-Content -Encoding ASCII root\Init '// harmless'
    $r=(& .\sch.exe scan --json root | ConvertFrom-Json)
    Check-Test ($LASTEXITCODE -eq 1 -and $r.complete -and $r.findings[0].severity -eq 'high') 'mixed-case init and JSON'
    Set-Content -Encoding ASCII root\Package.json '{}'
    Set-Content -Encoding ASCII target\tasks.json '{"tasks":[]}'
    foreach ($name in @('.vscode','.CLAUDE','.cursor','.cargo','.devcontainer','scripts')) {
        $p="$base\root\$name"
        New-Item -ItemType Junction -Path $p -Target "$base\target" | Out-Null
        $r=(& .\sch.exe scan --extended --json root | ConvertFrom-Json)
        Check-Test ($LASTEXITCODE -eq 2 -and !$r.complete -and $r.skipped_links -eq 1) "junction $name"
        [System.IO.Directory]::Delete($p, $false)
    }
    New-Item -ItemType Directory -Path root\.VSCODE,root\.CLAUDE | Out-Null
    Set-Content -Encoding ASCII root\.VSCODE\Tasks.json '{"tasks":[{"runOptions":{"runOn":"folderOpen"}}],"TASKS":[]}'
    Set-Content -Encoding ASCII root\.CLAUDE\Settings.json '{"hooks":{"demo":[]}}'
    Set-Content -Encoding ASCII root\.NPMRC 'ignore-scripts=false'
    $r=(& .\sch.exe scan --extended --strict --json root | ConvertFrom-Json)
    Check-Test ($LASTEXITCODE -eq 1 -and $r.complete -and $r.findings.Count -eq 3) 'portable settings'
    Push-Location root
    $v=(& ..\sch.exe verify --project --extended --json --fail-on=never | ConvertFrom-Json)
    Check-Test ($LASTEXITCODE -eq 0 -and $v.project_scan.findings.Count -eq 3) 'verify --project'
    Pop-Location
    $r=(& .\sch.exe scan --all-branches --json root | ConvertFrom-Json)
    Check-Test ($LASTEXITCODE -eq 2 -and !$r.complete) 'unsupported mode'
    Write-Output "All project scan checks passed."
    'SUCCESS' | Set-Content "$base\done"
} catch {
    "FAIL $_" | Set-Content "$base\done"
    throw
}
