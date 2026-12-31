//go:build windows

package verify

// goosDarwin: the tools work out their default directories under
// ~/Library on macOS (decision 60, envlocation.go).
const goosDarwin = false

// goosWindows: sch protects one account there. Paths are written as in
// sys_windows.go: /C/Users/ann.
const goosWindows = true

// pipConf is the name of pip's settings files, pythonCmd the usual name of
// Python, and envBin the folder of an environment that has its programs.
const pipConf, pythonCmd, envBin = "pip.ini", "python", "Scripts"

const composerSkipNeeds = "sch does not set this variable on Windows"

const (
	orWrapper     = ""
	wrapperAdvice = "sch has no wrappers on Windows."
)
