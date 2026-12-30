//go:build linux

package verify

// goosDarwin: the tools work out their default directories under
// ~/Library on macOS (decision 60, envlocation.go).
const goosDarwin = false

// goosWindows: sch protects one account there. Paths are written as in
// sys_windows.go: /C/Users/ann.
const goosWindows = false

// pipConf is the name of pip's settings files, pythonCmd the usual name of
// Python, and envBin the folder of an environment that has its programs.
const pipConf, pythonCmd, envBin = "pip.conf", "python3", "bin"

const composerSkipNeeds = "needs login shell env layer" + orWrapper

const (
	orWrapper     = " or the wrapper of sch apply --agent-host"
	wrapperAdvice = "Use sch apply --wrappers and activate the private PATH directory."
)
