//go:build linux || darwin || windows

package verify

import (
	"bytes"
	"errors"
	"io/fs"
	filepath "path"
	"regexp"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/sources"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// What verify judges differently on Windows. Its reference environment there
// has the folders of the account as Windows gives them (probe.BuildVerifyEnv),
// and APPDATA, LOCALAPPDATA and HOME of the session where those are clean paths,
// as sch apply follows them too (probe.PlacesOf).

// windowsFolder is the usual value of a variable that names a folder of the
// account, or "".
func windowsFolder(home, name string) string {
	if !goosWindows || home == "" {
		return ""
	}
	switch name {
	case "USERPROFILE":
		return home
	case "APPDATA":
		return filepath.Join(home, "AppData", "Roaming")
	case "LOCALAPPDATA":
		return filepath.Join(home, "AppData", "Local")
	}
	return ""
}

// localFolder is a tool's folder under LOCALAPPDATA, and appFolder one under
// APPDATA.
func localFolder(env map[string]string, home string, elem ...string) (string, string) {
	return accountFolder("LOCALAPPDATA", env, home, elem)
}

func appFolder(env map[string]string, home string, elem ...string) (string, string) {
	return accountFolder("APPDATA", env, home, elem)
}

func accountFolder(name string, env map[string]string, home string, elem []string) (dir, by string) {
	base := env[name]
	if base == "" {
		base = windowsFolder(home, name)
	} else {
		by = name
	}
	return filepath.Join(append([]string{base}, elem...)...), by
}

// windowsChildEnv is what the query of a tool gets from this session's folders.
func (c *runCtx) windowsChildEnv() []string {
	if !goosWindows {
		return nil
	}
	var env []string
	for _, name := range []string{"HOME", "APPDATA", "LOCALAPPDATA"} {
		if v := probe.CleanAbsEnv(c.env[name]); v != "" {
			env = append(env, name+"="+hostJoin(c.rootHost, v))
		}
	}
	return env
}

// homeOfNode is where npm, pnpm 10, Bundler and RubyGems look for the files of
// the account: they ask for HOME first.
func (c *runCtx) homeOfNode() string {
	if c.places.Home != "" {
		return c.places.Home
	}
	return c.opts.Home
}

// windowsMoved are the variables of Windows itself that pick settings or
// programs, for a session that has another value than the usual one.
var windowsMoved = []wideVar{
	{name: "USERPROFILE", how: "picks every settings file of the account"},
	{name: "APPDATA", how: "picks the settings of uv, Go, Composer and NuGet, and npm's global programs"},
	{name: "LOCALAPPDATA", how: "picks pnpm's settings and the caches"},
	{name: "HOMEDRIVE", how: "with HOMEPATH, where git looks for its settings if HOME is not set"},
	{name: "HOMEPATH", how: "with HOMEDRIVE, where git looks for its settings if HOME is not set"},
	{name: "SYSTEMROOT", how: "picks the programs of Windows"},
	{name: "WINDIR", how: "picks the programs of Windows"},
	{name: "SYSTEMDRIVE", how: "picks the settings of uv for all accounts"},
	{name: "PROGRAMDATA", how: "picks the settings for all accounts"},
	{name: "ALLUSERSPROFILE", how: "picks the settings for all accounts"},
	{name: "COMSPEC", how: "the shell that runs each script of npm, pnpm and Yarn"},
	{name: "PATHEXT", how: "picks the program that a name starts"},
}

// movedOnWindows reports whether name, one of windowsMoved, has another value
// than Windows gives it.
func (c *runCtx) movedOnWindows(name string) bool {
	v := c.env[name]
	switch name {
	case "HOMEDRIVE", "HOMEPATH":
		if c.env["HOME"] != "" {
			return false
		}
		drive, path := asciiUpper(c.env["HOMEDRIVE"]), strings.ReplaceAll(c.env["HOMEPATH"], `\`, "/")
		if len(drive) != 2 || drive[0] < 'A' || drive[0] > 'Z' || drive[1] != ':' {
			return true
		}
		home := filepath.Clean("/" + drive[:1] + "/" + path)
		return !strings.EqualFold(home, c.opts.Home) && !c.ownFolder(home)
	case "PATHEXT":
		return !strings.HasPrefix(asciiUpper(v)+";", ".COM;.EXE;.BAT;.CMD;")
	case "USERPROFILE", "APPDATA", "LOCALAPPDATA":
		return !strings.EqualFold(v, windowsFolder(c.opts.Home, name))
	}
	usual, known := probe.SystemFolders()[name]
	return known && !strings.EqualFold(v, usual)
}

// ownFolder reports whether dir is no project's and a folder that only the
// account and administrators can change, as on the drive with the home folders
// of a company. A drive that is not there counts too, as this one is away
// whenever the company's network is: git then takes USERPROFILE (MEASURED). A
// folder that is not there does not: others may be able to make it.
func (c *runCtx) ownFolder(dir string) bool {
	if c.opts.Resolver == nil || c.projectDir(dir) {
		return false
	}
	h, err := c.opts.Resolver.OpenDir(dir, c.opts.Policy)
	if err == nil {
		h.Close()
		return true
	}
	_, _, err = c.opts.Resolver.Look(dir[:2])
	return err != nil && !errors.Is(err, fs.ErrPermission)
}

// windowsNames are the names that Windows itself, its shells and its terminals
// set, and that change no install (the values that could are in windowsMoved).
var windowsNames = regexp.MustCompile(`^(?:COMMONPROGRAM(?:FILES|FILES\(X86\)|W6432)|PROGRAM(?:FILES|FILES\(X86\)|W6432)|` +
	`COMPUTERNAME|USERDOMAIN|USERDOMAIN_ROAMINGPROFILE|USERNAME|LOGONSERVER|SESSIONNAME|CLIENTNAME|PUBLIC|OS|DRIVERDATA|ONEDRIVE\w*|` +
	`NUMBER_OF_PROCESSORS|PROCESSOR_\w+|PROMPT|PSMODULEPATH|POWERSHELL_\w+|WSLENV|WT_\w+|MSYSTEM\w*|MSYS|MINGW_\w+|EXEPATH|PLINK_PROTOCOL|` +
	`FPS_BROWSER_\w+|ZES_ENABLE_SYSMAN|EFC_\w+|__COMPAT_LAYER|__PSLOCKDOWNPOLICY)$`)

// vouchedOnWindows reports whether the session's name is one of Windows itself
// that changes nothing at its value.
func (c *runCtx) vouchedOnWindows(name, v string) bool {
	if !goosWindows {
		return false
	}
	if slices.ContainsFunc(windowsMoved, func(w wideVar) bool { return w.name == name }) {
		return !c.movedOnWindows(name)
	}
	switch name {
	case "HOME":
		return probe.CleanAbsEnv(v) != "" // the queries get it too
	case "TMP", "TEMP", "TMPDIR":
		return c.safeTempDir(v)
	case "SHELL", "SSH_ASKPASS":
		return c.ofGit(v)
	case "PYTHONUTF8": // usual where the console has another code page
		return v == "0" || v == "1"
	}
	return windowsNames.MatchString(name)
}

var gitPrograms = []string{"bash.exe", "sh.exe", "zsh.exe", "fish.exe", "git-askpass.exe", "git-gui--askpass"}

// ofGit reports whether v is one of the programs that Git Bash names in each of
// its sessions, in a place where only the account and administrators can write.
func (c *runCtx) ofGit(v string) bool {
	if c.opts.Resolver == nil || !absPath(v) || v != filepath.Clean(v) || !slices.Contains(gitPrograms, strings.ToLower(filepath.Base(v))) {
		return false
	}
	h, err := c.opts.Resolver.OpenFile(v, c.opts.Policy)
	if err != nil {
		return false
	}
	h.Close()
	return true
}

// ownTemp reports whether v is the account's own folder for temporary files.
// Windows writes it with a short name (RUNNER~1) where the account has a long
// one.
func (c *runCtx) ownTemp(v string) bool {
	if !goosWindows || c.opts.Resolver == nil {
		return false
	}
	own := filepath.Join(windowsFolder(c.opts.Home, "LOCALAPPDATA"), "Temp")
	if strings.EqualFold(filepath.Clean(v), own) {
		return true
	}
	a, ok := c.shellFile(filepath.Clean(v), 0)
	b, ok2 := c.shellFile(own, 0)
	return ok && ok2 && (a.Path == b.Path || within(a.Path, b.Path)) // a session of Remote Desktop has one below
}

// absentOnWindows: any account may add to a folder that lies in C:\ itself, as
// an installer's often does. So the walk refuses such a folder, and what counts
// is whether p is there now.
func (c *runCtx) absentOnWindows(p string) bool {
	return goosWindows && c.kindOnWindows(p) == safefs.Missing
}

// homeFile is a settings file in homeOfNode.
func (c *runCtx) homeFile(elem ...string) string {
	return filepath.Join(append([]string{c.homeOfNode()}, elem...)...)
}

// uvDir is uv's own folder of settings for the account.
func (c *runCtx) uvDir() string {
	if goosWindows {
		return c.places.UV
	}
	return filepath.Join(c.xdg, "uv")
}

// systemData is a path in the folder of settings for all accounts. Any account
// can make a new one there, but not change what another one made.
func systemData(elem ...string) string {
	return filepath.Join(append([]string{probe.SystemFolders()["PROGRAMDATA"]}, elem...)...)
}

// samePath compares clean paths. Windows finds a file under its name in any
// case.
func samePath(a, b string) bool {
	return a == b || goosWindows && strings.EqualFold(a, b)
}

// managerHome is where a version manager has on Windows what it has at rel in
// the home folder elsewhere.
func managerHome(rel string) string {
	if goosWindows {
		for usual, there := range map[string]string{".volta": "AppData/Local/Volta", ".local/share/mise": "AppData/Local/mise", ".pyenv": ".pyenv/pyenv-win"} {
			if rel == usual || within(rel, usual) {
				return there + rel[len(usual):]
			}
		}
	}
	return rel
}

// shimOnWindows: Volta's shims for npm, pnpm and Yarn lie beside its own
// program, in the folder of all programs.
func (c *runCtx) shimOnWindows(m versionManager, path string) (string, bool) {
	if !goosWindows || m.name != "volta" {
		return "", false
	}
	for _, p := range probe.ProgramFiles(filepath.Join(filepath.Dir(path), m.link)) {
		if f, ok := c.shellFile(p, 0); ok && f.Exec {
			if r := probe.CleanAbsEnv(c.env[m.root]); r != "" {
				return r, true
			}
			return m.defaultRoot(c), true
		}
	}
	return "", false
}

var batchStarts = regexp.MustCompile(`(?im)(?:^|[\s"@=\\/])(node|php|ruby|python)(?:\.exe)?(?:["\s%]|$)`)

// batchProgram is the interpreter that a .cmd or .bat file starts by its name:
// it has no first line that says so. One that lies beside the file goes first.
func (c *runCtx) batchProgram(path, text string) string {
	if ext := strings.ToLower(filepath.Ext(path)); ext != ".cmd" && ext != ".bat" {
		return ""
	}
	m := batchStarts.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	name := strings.ToLower(m[1])
	if f, ok := c.shellFile(filepath.Join(filepath.Dir(path), name+".exe"), 0); ok && f.Exec {
		return ""
	}
	return name
}

var corepackFile = regexp.MustCompile(`(?i)[\\/]corepack[\\/](?:dist|shims)[\\/](?:yarn|yarnpkg|pnpm|pnpx|npm|npx)(?:\.js)?"`)

// isCorepack reports whether f, with its first bytes, is a shim of Corepack: a
// link into its folder, or on Windows a .cmd file that starts a file there.
func isCorepack(f trust.Peeked) bool {
	return corepackShim(f.Path) || goosWindows && corepackFile.Match(f.Head)
}

// pythonIn reports whether the Python that verify asked is that of the
// environment at prefix. One of conda has it in the folder itself on Windows.
func (c *runCtx) pythonIn(prefix string) bool {
	return c.foundIn("python3", prefix, envBin) || goosWindows && c.foundIn("python3", prefix)
}

// kindOnWindows and fileOnWindows look at a file as Python does, whoever could
// change it: a folder that an installer made in C:\ is open to every account. A
// Symlink is one that leads to another machine.
func (c *runCtx) kindOnWindows(path string) safefs.Kind {
	f, err := c.opts.Resolver.Peek(path, 0)
	switch {
	case isNotExist(err) || errors.Is(err, unix.ENOTDIR):
		return safefs.Missing
	case err == nil && f.Info.IsRegular():
		return safefs.Regular
	case err == nil && f.Info.IsDir():
		return safefs.Directory
	case errors.Is(err, unix.ENOTSUP):
		return safefs.Symlink
	}
	return safefs.Other
}

// leadsAway reports whether path leads to another machine, where sch looks at
// nothing.
func (c *runCtx) leadsAway(path string) bool {
	return goosWindows && !c.isRoot && c.opts.Resolver != nil && c.kindOnWindows(path) == safefs.Symlink
}

func (c *runCtx) fileOnWindows(path string, limit int64) (data []byte, missing bool) {
	f, err := c.opts.Resolver.Peek(path, int(limit)+1)
	if err != nil {
		return nil, isNotExist(err) || errors.Is(err, unix.ENOTDIR)
	}
	if !f.Info.IsRegular() || int64(len(f.Head)) > limit {
		return nil, false
	}
	return f.Head, false
}

// pthOnWindows: python._pth or python312._pth beside python.exe takes the place
// of the usual folders.
func (c *runCtx) pthOnWindows(bin string) bool {
	if !goosWindows {
		return false
	}
	f, _ := c.shellFile(bin, 1<<16)
	return slices.ContainsFunc(f.Names, func(n string) bool { return strings.HasSuffix(strings.ToLower(n), "._pth") })
}

// pythonPrefix is the folder of the installation or the environment of py.
func pythonPrefix(py string) string {
	if dir := filepath.Dir(py); !strings.EqualFold(filepath.Base(dir), envBin) {
		return dir
	}
	return filepath.Dir(filepath.Dir(py))
}

// pipOnWindows are the settings files that pip reads for py, in its order.
func (c *runCtx) pipOnWindows(py string) []string {
	files := []string{systemData("pip", pipConf)}
	if c.opts.Home != "" {
		files = append(files, filepath.Join(c.opts.Home, "pip", pipConf), filepath.Join(c.places.Pip, pipConf))
	}
	files = append(files, filepath.Join(pythonPrefix(py), pipConf))
	if f, ok := c.shellFile(py, 0); ok && !samePath(f.Path, py) {
		files = append(files, filepath.Join(pythonPrefix(f.Path), pipConf))
	}
	return files
}

// pipNoLog keeps pip from writing a log of its settings.
var pipNoLog = func() []string {
	if goosWindows { // pip wants a folder for a file named NUL
		return []string{"--log="}
	}
	return []string{"--log", "/dev/null"}
}()

// pipReadsAnother says more where pip has no wait, but its file has one.
func (c *runCtx) pipReadsAnother() string {
	if !goosWindows {
		return ""
	}
	own := filepath.Join(c.places.Pip, pipConf)
	if data, ok := c.readUserFile(own); !ok || !pipFileWaits(data) {
		return ""
	}
	packages, _ := localFolder(c.env, c.opts.Home, "Packages")
	return ". " + trust.Quote(own) + " has one, but this Python reads another file of that name: a Python from the Microsoft Store can have its own in " + trust.Quote(packages) + ", and then only that one counts"
}

// looksHereFirst: cmd.exe finds a program in the working folder before it looks
// at PATH (MEASURED), and it is cmd.exe that runs npm.cmd in PowerShell too. sch
// cannot tell from which shell it was started.
func (c *runCtx) looksHereFirst() bool {
	_, off := c.env["NODEFAULTCURRENTDIRECTORYINEXEPATH"]
	return goosWindows && !off
}

// hereEntry is the working folder wd as the first place of the search. A window
// of an administrator opens in System32, so a folder of the system is none of a
// project. Neither is a home folder that is on PATH.
func (c *runCtx) hereEntry(wd, path string) pathEntry {
	clean := filepath.Clean(wd)
	onPath := slices.ContainsFunc(strings.Split(path, ":"), func(e string) bool { return samePath(filepath.Clean(e), clean) })
	if !c.projectDir(clean) && (onPath || probe.SystemDir(c.opts.Resolver, clean)) {
		return pathEntry{dir: clean, clean: clean, here: true}
	}
	return pathEntry{dir: wd, project: true, here: true}
}

// startsHere is the file that cmd.exe starts for p, a name in the folder of a
// project: with each ending of PATHEXT, so also a script npm.vbs (MEASURED).
func (c *runCtx) startsHere(p string) (string, trust.Peeked, bool) {
	endings := c.env["PATHEXT"]
	if endings == "" {
		endings = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"
	}
	for _, e := range strings.Split(endings, ";") {
		if e = strings.ToLower(strings.TrimSpace(e)); len(e) < 2 || e[0] != '.' || strings.ContainsAny(e, `/\`) {
			continue
		}
		if f, ok := c.startable(p + e); ok {
			return p + e, f, true
		}
	}
	return "", trust.Peeked{}, false
}

// startable reports whether p, a file of the working folder, is one, or a link
// that sch cannot follow: a clone can bring one to another machine or through 41
// others, and the Command Prompt starts what is there.
func (c *runCtx) startable(p string) (trust.Peeked, bool) {
	f, err := c.shellLook(p, 0)
	return f, err == nil && f.Info.IsRegular() || !c.farHere && probe.Unseen(p, err)
}

// limitGradleJava: without JAVA_HOME gradle.bat starts java.exe by its name, and
// cmd.exe takes the one of the working folder (MEASURED). mvn.cmd looks on PATH.
func (c *runCtx) limitGradleJava() {
	if !c.looksHereFirst() || c.env["JAVA_HOME"] != "" || len(c.pathEntries) == 0 || !c.pathEntries[0].here || !c.pathEntries[0].project {
		return
	}
	java := strings.TrimSuffix(c.pathEntries[0].dir, "/") + "/java.exe"
	_, ok := c.startable(java)
	if !ok {
		_, _, ok = c.startsHere(java) // java.exe.bat too (MEASURED)
	}
	if ok {
		c.limitGate("gradle HTTPS-only repos", StatusGAP, d66Detail("gradle with java.exe", fromHere))
	}
}

// checkFarFolders: a tool whose settings folder lies on a network share reads what
// is there. sch does not, and has asked it about the usual folder instead.
func (c *runCtx) checkFarFolders() {
	if !goosWindows {
		return
	}
	for name, tools := range map[string][]string{"HOME": {"npm ", "bundler publish-age gate"}, "APPDATA": {"uv ", "go ", "composer plugin execution blocked"},
		"LOCALAPPDATA": {"pnpm age gate", "pnpm exotic-dep blocking"}, "GRADLE_USER_HOME": {"gradle HTTPS-only repos"}} {
		if v := c.env[name]; v == "" || probe.CleanAbsEnv(v) != "" {
			continue
		}
		for _, row := range slices.Clone(c.report.Rows) {
			if slices.ContainsFunc(tools, func(t string) bool { return strings.HasPrefix(row.Protection, t) }) {
				c.limitGate(row.Protection, StatusGAP, name+" is no folder on a drive of this machine. The tool reads its settings there, and sch neither writes nor reads them")
			}
		}
	}
}

// pyPython is the Python that the launcher py starts, which has its own way to
// pick one: often the newest, also where PATH has another. python.org installs
// py, and by default puts no python on PATH. where is set as sessionCopy's.
func (c *runCtx) pyPython() (virt, bin, where string) {
	_, py, ok := c.findTool("py")
	where = c.d66["py"]
	delete(c.d66, "py")
	delete(c.checkedTools, "py")
	if !ok || where != "" {
		return "", "", where
	}
	return c.pickedPython("py", py)
}

// whichPython asks a Python for its own program. A plain print would write it in
// the code page of Windows, where ö is no UTF-8 (MEASURED up to Python 3.14).
const whichPython = "import sys; sys.stdout.buffer.write(sys.executable.encode('utf-8', 'surrogatepass'))"

// pickedPython is the Python that the starter bin picks in this session.
func (c *runCtx) pickedPython(name, bin string) (virt, real, where string) {
	env := slices.Clone(c.childEnv)
	for _, name := range []string{"PY_PYTHON", "PY_PYTHON3", "PYTHON_MANAGER_DEFAULT", "PYTHON_MANAGER_DEFAULT_PLATFORM"} {
		if v := c.env[name]; v != "" {
			env = append(env, name+"="+v)
		}
	}
	switch active, ours := c.activeEnv(); {
	case active == "":
	case !ours:
		return "", "", name + " starts the Python that VIRTUAL_ENV names, in a project directory or on a network share; verify does not run project code (decision 66)"
	default:
		env = append(env, "VIRTUAL_ENV="+active)
	}
	out, ran := c.runTool(bin, env, "-I", "-S", "-c", whichPython)
	if !ran {
		// Python 2 has no -I. Its pip knows no wait, and py can still start it.
		if out, ran = c.runTool(bin, env, "-E", "-s", "-S", "-c", "import sys; sys.stdout.write(sys.executable)"); !ran {
			return "", "", ""
		}
	}
	virt = unix.FromNative(strings.TrimSpace(out))
	f, there := c.shellFile(virt, 0)
	switch {
	case !pythonPath(virt) || !there || !f.Exec:
		return "", "", name + " starts a Python that sch cannot look at"
	case c.projectDir(filepath.Dir(virt)) || c.projectDir(filepath.Dir(f.Path)):
		return "", "", d66Detail(name, fromProject)
	}
	return virt, c.runPath(virt, f), ""
}

// activeEnv is the environment that VIRTUAL_ENV names, where it has a Python, and
// whether verify may start that one: neither it nor the home of its Python, whose
// library runs even with -S, lies in a project or on a network share. py takes a
// name without a drive from the working folder, and C:.venv from the one of that
// drive.
func (c *runCtx) activeEnv() (dir string, ours bool) {
	v := c.env["VIRTUAL_ENV"]
	switch {
	case v == "":
		return "", false
	case strings.HasPrefix(v, "/"):
	case v[0] == '\\' || strings.Contains(v, ":") || !strings.HasPrefix(c.opts.WorkDir, "/"):
		return v, false // on a network share, or on a drive that sch does not know
	default:
		v = c.opts.WorkDir + "/" + strings.ReplaceAll(v, `\`, "/")
	}
	v = filepath.Clean(v)
	py := v + "/" + envBin + "/python.exe"
	switch c.kindOnWindows(py) {
	case safefs.Missing:
		return "", false
	case safefs.Regular:
		project, unclear := c.homePython(py)
		return v, !c.projectDir(v) && !project && !unclear
	}
	return v, false
}

// standsFor reports whether program is only another name of the Python py: the
// one of the Store and the ones of uv stand in for a file elsewhere.
func (c *runCtx) standsFor(program, py string) bool {
	f, ok := c.shellFile(program, 0)
	if !ok || !f.Exec {
		return false
	}
	out, ran := c.runTool(c.runPath(program, f), c.childEnv, "-I", "-S", "-c", whichPython)
	own := unix.FromNative(strings.TrimSpace(out))
	_, there := c.shellFile(own, 0)
	return ran && there && (samePath(py, own) || !c.otherPython(py, own))
}

// limitPy lowers the pip rows where py -m pip is not the pip that was checked,
// the one of python, but another Python's, and where a project has a python of its
// own.
func (c *runCtx) limitPy(checked, python string) {
	if !goosWindows || c.pipVer == nil {
		return
	}
	for _, name := range []string{"python", "python3"} {
		if i, path, f := c.shellHit(name, nil); i >= 0 && path != "" {
			if why, _, _ := c.copyGap(i, path, f); why != "" {
				c.limitPip(StatusGAP, d66Detail(name, why))
			}
		}
	}
	virt, _, where := c.pyPython()
	if where != "" {
		c.limitPip(StatusGAP, where)
		return
	}
	if virt == "" || samePath(virt, python) || !c.otherPython(virt, python) || c.standsFor(python, virt) {
		return
	}
	c.limitPip(StatusWEAK, "py -m pip uses another Python, whose pip may not know the wait; checked "+checked)
}

// findPython is findTool for the Python that people start. Windows has a
// stand-in for one that is not installed, which only leads to the Store. Python's
// install manager has starters named python.exe, one beside its py and one for the
// folder on PATH: it is the Python behind them that has the pip.
func (c *runCtx) findPython() (virt, bin string, ok bool) {
	if !goosWindows {
		return c.findTool("python3")
	}
	for _, name := range []string{"python", "python3"} {
		virt, bin, ok = c.findTool(name)
		if why := c.d66[name]; why != "" {
			delete(c.d66, name)
			c.d66["python3"] = why
			return "", "", false
		}
		delete(c.checkedTools, name)
		if !ok {
			continue
		}
		found := virt
		f, there := c.shellFile(virt, 0)
		_, manager := c.shellFile(filepath.Dir(virt)+"/pymanager.exe", 0)
		if _, starter := c.shellFile(virt+".__target__", 0); starter { // it does not follow VIRTUAL_ENV (MEASURED)
			virt = c.launcherPython(virt)
			f, there = c.shellFile(virt, 0)
			why := ""
			switch {
			case virt == "" || c.leadsAway(virt):
				why = name + " starts a Python that sch cannot look at"
			case !there || !f.Exec:
				continue
			case c.projectDir(filepath.Dir(virt)) || c.projectDir(filepath.Dir(f.Path)):
				why = d66Detail(name, fromProject)
			}
			if why != "" {
				if c.d66 == nil {
					c.d66 = map[string]string{}
				}
				c.d66["python3"] = why
				return "", "", false
			}
			bin = c.runPath(virt, f)
		} else if manager || batch(virt) { // pyenv-win has a python.bat
			var where string
			if virt, bin, where = c.pickedPython(name, bin); where != "" {
				if c.d66 == nil {
					c.d66 = map[string]string{}
				}
				c.d66["python3"] = where
				return "", "", false
			} else if virt == "" {
				continue
			}
		} else if there && f.Info.Size == 0 && strings.EqualFold(filepath.Base(filepath.Dir(virt)), "WindowsApps") {
			if _, ran := c.runTool(bin, c.childEnv, "--version"); !ran {
				continue
			}
		}
		c.checkedTools["python3"] = found
		return virt, bin, true
	}
	virt, bin, where := c.pyPython()
	if where != "" {
		if c.d66 == nil {
			c.d66 = map[string]string{}
		}
		c.d66["python3"] = where
	}
	if virt == "" {
		return "", "", false
	}
	c.checkedTools["python3"] = virt
	return virt, bin, true
}

// launcherPython is the Python that path starts, a pip.exe or poetry.exe as pip
// makes them: a program with the first line of the script and a zip archive at
// its end. Python's install manager writes the name in a file beside its own. It
// is "" for any other, such as one that uv made.
func (c *runCtx) launcherPython(path string) string {
	if f, ok := c.shellFile(path+".__target__", 4096); ok && f.Info.IsRegular() {
		return namedPython(strings.TrimSpace(string(f.Head)))
	}
	f, ok := c.shellFile(path, 1<<19)
	if !ok || int64(len(f.Head)) != f.Info.Size {
		return ""
	}
	return launcherLine(f.Head)
}

func launcherLine(program []byte) string {
	zip := bytes.Index(program, []byte("\nPK\x03\x04"))
	if zip < 0 {
		return ""
	}
	line := program[max(0, zip-1024):zip]
	at := bytes.LastIndex(line, []byte("#!"))
	if at < 0 || bytes.IndexByte(line[at:], '\n') >= 0 {
		return ""
	}
	py := strings.TrimSpace(string(line[at+2:]))
	if quoted, ok := strings.CutPrefix(py, `"`); ok {
		py, _, _ = strings.Cut(quoted, `"`)
	} else if end := strings.Index(asciiLower(py), ".exe"); end >= 0 {
		py = py[:end+len(".exe")]
	}
	return namedPython(py)
}

// namedPython is text as a path of sch, where it is a full path of Windows.
// One like /C/x is none: Windows looks for it on the drive it is on.
func namedPython(text string) string {
	if py := unix.FromNative(text); py != text && pythonPath(py) {
		return py
	}
	return ""
}

// batch reports whether a program is a script for cmd.exe.
func batch(path string) bool {
	e := strings.ToLower(filepath.Ext(path))
	return e == ".bat" || e == ".cmd"
}

// otherPipOnWindows reports whether the pip at path is another one than that of
// the Python program. pip.exe lies beside python.exe in an environment, and in
// the folder Scripts of an installation.
func (c *runCtx) otherPipOnWindows(path, program, launcher string) bool {
	py := c.launcherPython(path)
	switch dir, own := filepath.Dir(path), filepath.Dir(program); {
	case launcher != "":
		return !samePath(py, launcher)
	case py != "":
		return !samePath(py, program) && (c.leadsAway(py) || c.otherPython(py, program))
	case batch(path) && batch(c.checkedTools["python3"]):
		return !samePath(dir, filepath.Dir(c.checkedTools["python3"])) // both are starters of one manager
	default:
		return !samePath(dir, own) && !samePath(dir, own+"/"+envBin)
	}
}

// poetryOnWindows is the version of the one Poetry beside the Python that its
// program starts.
func (c *runCtx) poetryOnWindows(launcher string) policy.Version {
	py := c.launcherPython(launcher)
	if py == "" || c.projectDir(filepath.Dir(py)) {
		return nil
	}
	f, _ := c.shellFile(pythonPrefix(py)+"/Lib/site-packages", 1<<14)
	var found policy.Version
	for _, n := range f.Names {
		name, ok := strings.CutSuffix(strings.ToLower(n), ".dist-info")
		if version, is := strings.CutPrefix(name, "poetry-"); ok && is {
			v, err := policy.ParseVersion(version)
			if err != nil || found != nil {
				return nil
			}
			found = v
		}
	}
	return found
}

// ownFilesOnWindows are the person's own settings files for set, and those for
// all accounts, where Windows has them.
func (c *runCtx) ownFilesOnWindows(set sources.Set) (out []string) {
	add := func(dir string, names ...string) {
		for _, n := range names {
			if dir != "" {
				out = append(out, filepath.Join(dir, n))
			}
		}
	}
	switch set {
	case sources.JavaScript:
		add(c.homeOfNode(), ".npmrc")
		npm, _ := appFolder(c.env, c.opts.Home, "npm")
		add(npm, "etc/npmrc")
		add(c.places.Pnpm, "rc", "config.yaml", "auth.ini")
	case sources.Python:
		add(systemData(), "uv/uv.toml", "pip/pip.ini")
		add(c.opts.Home, "pip/pip.ini")
		add(c.places.Pip, pipConf)
		add(c.places.UV, "uv.toml")
		add(c.places.Poetry, "config.toml")
	case sources.Ruby:
		add(c.homeOfNode(), ".bundle/config", ".gemrc")
		add(systemData(), "gemrc")
	case sources.PHP:
		add(c.places.Composer, "config.json", "auth.json")
	case sources.DotNet:
		add(c.places.NuGet, "NuGet.Config")
		for _, dir := range []string{c.places.NuGet + "/config", probe.SystemFolders()["PROGRAMFILES"] + " (x86)/NuGet/Config"} {
			f, _ := c.shellFile(dir, 64)
			add(dir, f.Names...)
		}
	}
	return out
}

// checkOpenFolders names settings of a tool that another account could have made
// for this one. Cargo and Maven look in each folder above a project, up to the
// top of the drive, and every account can make a folder there and files in it
// (MEASURED).
// So the drives of the home folder and of the working folder count. An account can
// also make the folders of pip and uv in C:\ProgramData, whose own checks judge
// them, but no file in C:\ProgramData itself, as the one of RubyGems (MEASURED).
func (c *runCtx) checkOpenFolders() {
	if !goosWindows {
		return
	}
	places := []string{c.opts.Home, c.opts.WorkDir}
	if c.projects != nil {
		places = append(places, c.projects.SearchFrom)
	}
	var tops []string
	for _, p := range places {
		rest, full := strings.CutPrefix(p, "/") // a share has no top that others can add to
		drive, _, _ := strings.Cut(rest, "/")
		if full && drive != "" && !slices.Contains(tops, "/"+drive) {
			tops = append(tops, "/"+drive)
		}
	}
	for _, top := range tops {
		for _, f := range []string{".cargo/config", ".cargo/config.toml"} {
			p := filepath.Join(top, f)
			if c.kindOnWindows(p) == safefs.Missing {
				continue
			}
			if h, err := c.opts.Resolver.OpenFile(p, c.opts.Policy); err == nil {
				h.Close()
				continue
			}
			c.limitGate("cargo publish-age gate", StatusGAP, trust.Quote(p)+" is a file that other accounts can change, and cargo reads it for each project on that drive, before your own settings")
		}
		// Maven takes its own options from the nearest .mvn above a project, also
		// which settings.xml it reads and which code it loads (MEASURED).
		p := filepath.Join(top, ".mvn")
		if c.kindOnWindows(p) == safefs.Missing {
			continue
		}
		if h, err := c.opts.Resolver.OpenDir(p, c.opts.Policy); err == nil {
			h.Close()
			continue
		}
		c.limitGate("maven settings honored", StatusGAP, trust.Quote(p)+" is a folder that other accounts can change, and Maven takes options from it for each project on that drive that has no .mvn of its own, such as another settings.xml")
	}
}
