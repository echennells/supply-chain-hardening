$ErrorActionPreference = 'Continue'
git fetch -q --depth 1 origin 49f3073c539a6b9295c5400cf6eec7bbff646c86 2>&1 | Out-Null
git worktree add -q C:\earlier 49f3073c539a6b9295c5400cf6eec7bbff646c86 2>&1 | Out-Null
Push-Location C:\earlier; $env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\earlier\sch.exe ./cmd/sch; Pop-Location
"earlier: $((Get-Item C:\sch\earlier\sch.exe).Length)"
python -B try/admin.py C:\sch\sch.exe 2>&1
