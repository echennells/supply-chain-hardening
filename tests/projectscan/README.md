# Project scan tests

Use a disposable Linux guest as an ordinary account with private temporary
storage, system Git 2.31 or newer at `/usr/bin/git` and Python 3. The tests
create their own temporary home and repository. No project installation,
external network or production credentials are needed. Allow loopback TCP
for the Git test. The Go suite serves a throwaway private repository over
local TLS, verifies access control and checks the selected tips.

```sh
make build
go test -count=1 ./internal/projectscan
go test -run '^$' -fuzz '^FuzzProjectFiles$' -fuzztime=100000x ./internal/projectscan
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
