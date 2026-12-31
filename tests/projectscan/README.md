# Project scan tests

Use a disposable Linux guest as an ordinary account with private temporary
storage, system Git 2.32 or newer at `/usr/bin/git` and Python 3. The tests
create their own temporary home and repository. No project installation,
external network or production credentials are needed. Allow loopback TCP
for the Git test. The Go suite serves a throwaway private repository over
local TLS, verifies access control and checks the selected tips.

```sh
make build
go test -count=1 ./internal/projectscan
go test -run '^$' -fuzz '^FuzzProjectFiles$' -fuzztime=100000x ./internal/projectscan
go test -run '^$' -fuzz '^FuzzReviewChanges$' -fuzztime=100000x ./internal/projectscan
go test -run '^$' -fuzz '^FuzzRemoteInputs$' -fuzztime=100000x ./internal/projectscan
go test -run '^$' -fuzz '^FuzzGitRelay$' -fuzztime=100000x ./internal/projectscan
go test -count=1 ./internal/verify -run '^TestProjectScanExit$'
python3 -I -B tests/projectscan/check.py ./sch
python3 -I -B tests/projectscan/extended.py ./sch
python3 -I -B tests/projectscan/npm.py ./sch /path/to/installed/node-and-npm/bin
```

The extended fixture compares 35 inert patterns with paired controls in four
directory layouts. It also checks two baseline views and six invalid inputs.
The npm fixture runs a harmless generated script with an empty local entry
point. It compares ordinary launch, a clean gated launch and a refusal. It
installs no dependencies. The tool directory must be trusted and outside
the temporary project.


The local TLS test uses 42 distinct branch tips to exercise larger requests.
The CLI fixture includes 46 aliases of a commit with 5,000 extra entries,
a tracked dependency, an oversized font and a workspace settings submodule.
The launcher checks cover direct and PATH-based interpreter selection and
the mixed-case manifest regression. All these checks use disposable data.

## Native Windows

On a disposable NTFS volume use a fresh scratch directory with only
`windows.ps1`, `sch.exe` and `projectscan.test.exe`. The last file is built
with `go test -c -o projectscan.test.exe ./internal/projectscan` for Windows.
Run `powershell.exe -NoProfile -File .\windows.ps1` as an ordinary account.
Check `done`, `results.txt` and `gotests.txt`. The script creates its own
fixtures, including directory junctions, under that scratch directory.
