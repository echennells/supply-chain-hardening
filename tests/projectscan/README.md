# Project scan tests

Use a disposable Linux or macOS guest as an ordinary account with private temporary
storage, system Git 2.32 or newer at `/usr/bin/git` and Python 3. The tests
create their own temporary home and repository. No project installation,
external network or production credentials are needed. Allow loopback TCP
for the Git test. The Go suite serves a throwaway private repository over
local TLS, verifies access control and checks the selected tips.

```sh
make build
go test -count=1 ./internal/projectscan
go test -run '^$' -fuzz '^FuzzProjectFiles$' -fuzztime=100000x ./internal/projectscan
go test -run '^$' -fuzz '^FuzzStartsHidden$' -fuzztime=100000x ./internal/projectscan
go test -run '^$' -fuzz '^FuzzReviewChanges$' -fuzztime=100000x ./internal/projectscan
go test -run '^$' -fuzz '^FuzzRemoteInputs$' -fuzztime=100000x ./internal/projectscan
go test -run '^$' -fuzz '^FuzzGitRelay$' -fuzztime=100000x ./internal/projectscan
go test -count=1 ./internal/verify -run '^TestProjectScanExit$'
python3 -I -B tests/projectscan/check.py ./sch
python3 -I -B tests/projectscan/extended.py ./sch
python3 -I -B tests/projectscan/npm.py ./sch /path/to/installed/node-and-npm/bin
```

The extended fixture compares 57 inert patterns with paired controls in four
directory layouts. It also checks two baseline views and six invalid inputs.
The npm fixture runs a harmless generated script with an empty local entry
point. It confirms that the real npm starts what the scan reports, and that
an ordinary script gives no finding. It installs no dependencies.

The local TLS test uses 42 distinct branch tips to exercise larger requests.
The CLI fixture includes 46 aliases of a commit with 5,000 extra entries,
a tracked dependency, an oversized font and a workspace settings submodule.
All these checks use disposable data.

`repairs_test.go` lists forms that a real tool accepted while the scan reported
nothing, each beside an ordinary file that must stay without a finding.

## Continuous integration

`.github/workflows/project-scan.yml` runs the Go and CLI tests on Linux, on
Apple Silicon and Intel Macs and on Windows. The Macs also check a
case-insensitive volume and a private copy of Node.js with npm.

## Native Windows

On a disposable NTFS volume use a fresh scratch directory with only
`windows.ps1`, `sch.exe` and `projectscan.test.exe`. The last file is built
with `go test -c -o projectscan.test.exe ./internal/projectscan` for Windows.
Run `powershell.exe -NoProfile -File .\windows.ps1` as an ordinary account.
Check `done`, `results.txt` and `gotests.txt`. The script creates its own
fixtures, including directory junctions, under that scratch directory.
