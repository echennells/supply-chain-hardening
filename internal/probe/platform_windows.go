package probe

import (
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	filepath "path"
	hostpath "path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/windows"
)

// Paths are written as in sys_windows.go: /C/Users/ann.

const onWindows = true

func hostGlob(pattern string) ([]string, error) {
	// A backslash quotes a character in the patterns of sch, and separates
	// folders in those of Go on Windows, which has nothing to quote with. So a
	// name with such a character is looked for as it is.
	pattern = strings.NewReplacer(`\*`, "*", `\?`, "?", `\[`, "[[]", `\\`, `\`).Replace(pattern)
	found, err := hostpath.Glob(unix.Native(pattern))
	for i, p := range found {
		found[i] = unix.FromNative(p)
	}
	return found, err
}

// programFiles are the names under which a shell finds the program p, in the
// order of Windows (PATHEXT).
func programFiles(p string) []string {
	if unix.Program(p) {
		return []string{p}
	}
	return []string{p + ".com", p + ".exe", p + ".bat", p + ".cmd"}
}

func programName(p string) string {
	base := filepath.Base(p)
	if unix.Program(base) {
		return strings.ToLower(strings.TrimSuffix(base, filepath.Ext(base)))
	}
	return base
}

func roaming(home string) string { return filepath.Join(home, "AppData", "Roaming") }

func local(home string) string { return filepath.Join(home, "AppData", "Local") }

func knownFolder(id *windows.KNOWNFOLDERID, fallback string) string {
	if p, err := windows.KnownFolderPath(id, windows.KF_FLAG_DONT_VERIFY); err == nil {
		if own := unix.FromNative(p); own != p {
			return own
		}
	}
	return fallback
}

func programFolder() string {
	return knownFolder(windows.FOLDERID_ProgramFiles, "/C/Program Files")
}

func programData() string { return knownFolder(windows.FOLDERID_ProgramData, "/C/ProgramData") }

func systemFolder() string { return knownFolder(windows.FOLDERID_System, "/C/Windows/System32") }

func systemFolders() map[string]string {
	system, data := systemFolder(), programData()
	dir := filepath.Dir(system)
	return map[string]string{
		"SYSTEMROOT": dir, "WINDIR": dir, "SYSTEMDRIVE": dir[1:2] + ":", "COMSPEC": system + "/cmd.exe",
		"PROGRAMDATA": data, "ALLUSERSPROFILE": data, "PROGRAMFILES": programFolder(),
	}
}

// ofSystem reports whether h, which no ordinary account owns, is a folder of
// Windows or of the programs for all accounts. The owner alone says too little: an
// administrator can make a folder for a person's work, also in there.
func ofSystem(h *trust.Handle) bool {
	path, programs := strings.ToLower(h.Path()), strings.ToLower(programFolder())
	for _, dir := range []string{strings.ToLower(filepath.Dir(systemFolder())), programs, programs + " (x86)"} {
		if path == dir || within(path, dir) {
			return !unix.Given(h.Fd())
		}
	}
	return false
}

func installDirs(home string) []string {
	programs, data := programFolder(), programData()
	dirs := []string{
		programs + "/nodejs", programs + "/Volta", programs + "/Go/bin", programs + "/dotnet",
		data + "/chocolatey/bin", data + "/ComposerSetup/bin", data + "/scoop/shims",
	}
	if home != "" {
		dirs = append(dirs,
			roaming(home)+"/npm", local(home)+"/pnpm", local(home)+"/pnpm/bin", local(home)+"/Volta/bin",
			home+"/.bun/bin", home+"/.deno/bin", home+"/.cargo/bin", home+"/.local/bin", home+"/go/bin",
			home+"/scoop/shims", roaming(home)+"/Python/Scripts", local(home)+"/Microsoft/WinGet/Links",
		)
	}
	return dirs
}

// moreGlobs: on Windows a Node has its packages beside node.exe, not in lib.
func moreGlobs(tool, home string, env map[string]string) []string {
	in := func(parts ...string) string {
		return filepath.Join(append(parts, "node_modules", tool, "package.json")...)
	}
	globs := []string{in(programFolder(), "nodejs")}
	dirs := func(name string, fallback ...string) []string {
		if d := cleanAbsEnv(env[name]); d != "" {
			return append([]string{d}, fallback...)
		}
		return fallback
	}
	if home == "" {
		return globs
	}
	home = globQuote.Replace(home)
	globs = append(globs, in(roaming(home), "npm"), in(local(home), "pnpm", "nodejs", "*"), in(home, "scoop", "apps", "nodejs*", "*"), in(local(home), "nvs", "node", "*", "*"))
	for _, d := range dirs("NVM_HOME", roaming(home)+"/nvm", local(home)+"/nvm", programData()+"/nvm") {
		globs = append(globs, in(d, "v*"))
	}
	for _, d := range dirs("FNM_DIR", roaming(home)+"/fnm", local(home)+"/fnm") {
		globs = append(globs, in(d, "node-versions", "*", "installation"))
	}
	for _, d := range dirs("MISE_DATA_DIR", local(home)+"/mise") {
		globs = append(globs, in(d, "installs", "node", "*"))
	}
	for _, d := range dirs("VOLTA_HOME", local(home)+"/Volta") {
		globs = append(globs, in(d, "tools", "image", "node", "*"), in(d, "tools", "image", "packages", tool), filepath.Join(d, "tools", "image", tool, "*", "package.json"))
	}
	return globs
}

func npmPrefix(p string) string { return filepath.Dir(p) }

// npmOfNode asks an npm.cmd of Node.js in another way, if done says so. Such a
// file does not start the npm beside it if there is one in npm's folder for global
// packages (MEASURED), and an administrator can have made that folder one for all
// accounts. So sch asks first where it is. It starts npm.cmd only if nobody else
// can put an npm there. Else the npm beside npm.cmd says where the settings are,
// and a package.json which version a person gets.
func (search *toolSearch) npmOfNode(bin string, env, args []string) (out string, ok, done bool) {
	const program = "node_modules/npm/bin/npm-cli.js"
	dir := filepath.Dir(bin)
	if !strings.EqualFold(filepath.Base(bin), "npm.cmd") {
		return "", false, false
	}
	if _, _, err := search.r.Look(dir + "/" + program); err != nil {
		return "", false, false
	}
	node := search.resolveUserExec(dir + "/node")
	if node == "" {
		node = search.lookPath("node", search.childDirs)
	}
	if node == "" {
		return "", false, true
	}
	ask := func(args ...string) (string, bool) {
		return runTool(node, env, append([]string{dir + "/" + program}, args...)...)
	}
	key := bin + "\n" + strings.Join(env, "\n")
	global, asked := search.globals[key]
	if !asked {
		if out, ok := ask("prefix", "-g"); ok {
			global = cleanAbsEnv(lastNonEmptyLine(out))
		}
		if search.globals != nil {
			search.globals[key] = global
		}
	}
	switch {
	case global == "": // it is not known, or on no drive
		return "", false, true
	case search.onlyOurs(global + "/" + program):
		return "", false, false
	case !slices.Equal(args, []string{"--version"}):
		out, ok = ask(args...)
		return out, ok, true
	}
	if _, _, err := search.r.Look(global + "/" + program); err == nil {
		dir = global
	}
	if v := search.packageVersion("npm", dir+"/node_modules/npm/package.json"); v != nil {
		return v.String(), true, true
	}
	return "", false, true
}

// inStarter finds the files that a .cmd file names in its own folder, which is
// %~dp0 there, by its own name without the ending (%~dpn0), or by their full path.
var inStarter = regexp.MustCompile(`(?i)%(?:~dp0|dp0%)([\\/]?%~n0)?([^"%;*?<>|\r\n]*)|%~dpn0([^"%;*?<>|\r\n]*)|\b([a-z]:[\\/][^"%;*?<>|\r\n]+)`)

var remark = regexp.MustCompile(`(?i)^[\s@]*(?:rem\b|::)`)

// partsOurs reports whether nobody else can change what the .cmd file p, opened
// as h, starts: npm.cmd is one line about the node.exe and the script beside it.
func (search *toolSearch) partsOurs(p string, h *trust.Handle) bool {
	if e := strings.ToLower(filepath.Ext(p)); e != ".cmd" && e != ".bat" {
		return true
	}
	text, err := io.ReadAll(io.NewSectionReader(h.File(), 0, maxOutput))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(text), "\n") {
		if remark.MatchString(line) {
			continue
		}
		for i, part := range strings.Split(line, `"`) {
			for _, m := range inStarter.FindAllStringSubmatch(part, -1) {
				name := m[2] + m[3] + m[4]
				if end := strings.IndexAny(name, " \t,=&()"); i%2 == 0 && end >= 0 { // not between quotes
					name = name[:end]
				}
				name = strings.ReplaceAll(strings.TrimRight(name, " ."), `\`, "/")
				switch {
				case m[4] != "":
					name = unix.FromNative(name)
				case m[1] != "" || strings.HasPrefix(strings.ToLower(m[0]), "%~dpn0"):
					name = strings.TrimSuffix(p, filepath.Ext(p)) + name
				default:
					name = filepath.Dir(p) + "/" + name
				}
				if name = filepath.Clean(name); name != filepath.Dir(p) && !search.onlyOurs(name) {
					return false
				}
			}
		}
	}
	return true
}

// onlyOurs reports whether nobody else can change the file or folder at path, or
// make it.
func (search *toolSearch) onlyOurs(path string) bool {
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		h, err := search.r.OpenDir(p, search.pol)
		if err == nil {
			h.Close()
			break
		}
		if !errors.Is(err, unix.ENOENT) || p == "/" {
			return false
		}
	}
	h, err := search.r.OpenFile(path, search.pol)
	if err != nil {
		h, err = search.r.OpenDir(path, search.pol)
	}
	if err == nil {
		h.Close()
	}
	return err == nil || errors.Is(err, unix.ENOENT)
}

// Unseen reports whether a program can find something at path although sch, which
// got err there, cannot look at it: behind a chain of more links than sch follows,
// on another machine, or below a folder that this account may only pass through.
// Windows installs the apps of its store below a folder of the last kind.
func Unseen(path string, err error) bool {
	switch {
	case err == nil, errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ENXIO):
		return false
	case errors.Is(err, unix.ENOTSUP), !strings.HasPrefix(path, "/"): // another machine, which sch does not ask
		return true
	case errors.Is(err, unix.EACCES) && within(strings.ToLower(path), strings.ToLower(programFolder())+"/windowsapps"):
		return false
	}
	name, err := windows.UTF16PtrFromString(unix.Native(path))
	if err != nil {
		return false
	}
	_, err = windows.GetFileAttributes(name)
	return err == nil
}

func besideProgram(p, name string) string {
	return filepath.Join(filepath.Dir(p), "node_modules", name, "package.json")
}

// lists are the variables that hold more than one folder.
var lists = map[string]bool{
	"PATH": true, "GOPATH": true, "NODE_PATH": true, "PYTHONPATH": true, "GEM_PATH": true,
	"XDG_CONFIG_DIRS": true, "XDG_DATA_DIRS": true,
}

// OneShell ends an entry of PATH that a shell can pass over, which is every one that
// is not written plainly. No other entry ends so. MEASURED on Windows 10 and Server
// 2025: PowerShell passes over one with quotes, the Command Prompt over one with a
// space in front and, on Windows 10, over one that starts with \\?\, and both over
// one with a space at its end, where other programs look.
const OneShell = "/."

var devicePath = regexp.MustCompile(`^[\\/]{2}[?.][\\/]`)

// pathFolders are the entries of a PATH as sch writes them. To the Command Prompt a ;
// between quotes is part of a name, and a quote without its pair takes all that
// follows (MEASURED). To the others each ; ends an entry. Both readings count.
func pathFolders(v string) (dirs []string) {
	add := func(entry string, odd bool) {
		plain := strings.TrimSpace(strings.ReplaceAll(entry, `"`, ""))
		d := fromSession(plain)
		if strings.Contains(d, ":") { // C:tools is a folder too, and one that sch cannot name
			if strings.Contains(entry, ";") {
				return // no folder's name has both
			}
			d = strings.TrimPrefix(strings.ReplaceAll(d, ":", "?"), "/")
		}
		if d == "" {
			return
		}
		if odd || plain != entry || devicePath.MatchString(entry) {
			d += OneShell
		}
		dirs = append(dirs, d)
	}
	start, quoted := 0, false
	for i := 0; i <= len(v); i++ {
		if i < len(v) && v[i] == '"' {
			quoted = !quoted
		}
		if i < len(v) && (v[i] != ';' || quoted) {
			continue
		}
		whole := v[start:i]
		start = i + 1
		entries := strings.Split(whole, ";")
		if len(entries) > 1 {
			add(whole, true)
		}
		for _, e := range entries {
			add(e, len(entries) > 1 && !quoted) // behind a quote without its pair the Command Prompt finds nothing
		}
	}
	return dirs
}

// ourEnv writes the names of variables in capitals, since case means nothing
// to Windows, except npm's and pnpm's, which those look for in any case. It
// writes full paths as sch does, and lists of them with colons. Git Bash can
// hand down a name in two spellings. The one in capitals counts here, or else
// the first in the order of the letters.
func ourEnv(env map[string]string) map[string]string {
	if env == nil {
		return nil
	}
	out := make(map[string]string, len(env))
	for _, k := range slices.Sorted(maps.Keys(env)) { // capitals come first
		v := env[k]
		if k == "" || k[0] == '=' {
			continue // the folder of each drive, which cmd.exe keeps there
		}
		if l := strings.ToLower(k); !strings.HasPrefix(l, "npm_") && !strings.HasPrefix(l, "pnpm_") {
			k = strings.ToUpper(k)
		}
		if _, twice := out[k]; twice {
			continue
		}
		if lists[k] {
			var dirs []string
			if k == "PATH" {
				dirs = pathFolders(v)
			} else {
				for _, entry := range strings.Split(v, ";") {
					if d := fromSession(strings.Trim(strings.TrimSpace(entry), `"`)); d != "" && !strings.Contains(d, ":") {
						dirs = append(dirs, d)
					}
				}
			}
			v = strings.Join(dirs, ":")
		} else if k != "HOMEPATH" { // that one belongs to HOMEDRIVE
			v = fromSession(v)
		}
		out[k] = v
	}
	return out
}

// fromSession is unix.FromNative for a value of the session. One that starts with
// a single slash is a folder on the drive of the working folder to each program
// here (/c/Users is C:\c\Users), and must not count as sch's way to write C:\Users.
// One with two is on another machine, and Git Bash writes it //server/share. But
// \\?\C:\Users is C:\Users, however its slashes are written (MEASURED).
func fromSession(v string) string {
	slash := func(n int) bool { return len(v) > n && (v[n] == '/' || v[n] == '\\') }
	if !slash(0) {
		return unix.FromNative(v)
	}
	if slash(1) {
		if len(v) > 4 && (v[2] == '?' || v[2] == '.') && slash(3) {
			if own := unix.FromNative(v[4:]); own != v[4:] {
				return own
			}
		}
		return `\\` + v[2:]
	}
	wd, _ := os.Getwd()
	if wd = unix.FromNative(wd); !strings.HasPrefix(wd, "/") || len(wd) < 2 {
		return `\` + v[1:]
	}
	return unix.FromNative(wd[1:2] + ":" + v)
}

// native is unix.Native, and also turns the path that leads nowhere into the one
// of Windows. As it is, it would be a folder that any account can make.
func native(p string) string {
	if rest, ok := strings.CutPrefix(p, "/dev/null"); ok && (rest == "" || rest[0] == '/') {
		return "NUL" + strings.ReplaceAll(rest, "/", `\`)
	}
	return unix.Native(p)
}

// childEnv is ourEnv the other way round, for a program that sch starts.
func childEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		switch {
		case lists[k]:
			dirs := strings.Split(v, ":")
			for i, d := range dirs {
				if dirs[i] = native(d); strings.Contains(dirs[i], ";") {
					dirs[i] = noDirs // or it would be two other folders
				}
			}
			v = strings.Join(dirs, ";")
		default:
			v = native(v)
		}
		out = append(out, k+"="+v)
	}
	return out
}

// listSigns are the signs that end an entry of PATH: the one of sch and, for a
// program that sch starts, the one of Windows. There a folder with it in its name
// would be two others, and nobody has looked at those.
const listSigns = ":;"

// noDirs is the PATH of a program that is to find no other.
const noDirs = "NUL"

// systemEnv is what a program of Windows needs to start, and where it looks
// for the account's settings. A program that finds no folder for its
// temporary files uses the one of Windows.
func systemEnv(home string) []string {
	var env []string
	for name, v := range systemFolders() {
		env = append(env, name+"="+v)
	}
	slices.Sort(env)
	env = append(env, "PATHEXT=.COM;.EXE;.BAT;.CMD",
		// cmd.exe looks for a program in the current folder first otherwise.
		"NODEFAULTCURRENTDIRECTORYINEXEPATH=1",
		// Python's install manager fetches a Python otherwise where there is none.
		"PYTHON_MANAGER_AUTOMATIC_INSTALL=false")
	if home != "" {
		env = append(env, "USERPROFILE="+home, "APPDATA="+roaming(home), "LOCALAPPDATA="+local(home), "TEMP="+local(home)+"/Temp", "TMP="+local(home)+"/Temp")
	}
	return env
}

var ordinary = regexp.MustCompile(`^[\pL\pN\\/:._~+-]*$`)

// batchLine is the command line for a .cmd or .bat with another sign than these in its
// path or in an argument. cmd.exe, which runs it, takes away the first and the last
// quote of most lines, and then ends the name at a sign: C:\a;b\npm.cmd started
// C:\a.cmd, and "C:\R&D x\npm.cmd" C:\R.cmd. With one more pair around all of it each
// name was right (MEASURED on Windows 10 and Server 2025), but for one with a variable
// of the program between two percent signs, which cmd.exe replaces in quotes too. For
// all others it is "", and Go writes the line.
func batchLine(args []string) string {
	odd := !ordinary.MatchString(strings.ReplaceAll(args[0], " ", ""))
	line := `""` + args[0] + `"`
	for _, a := range args[1:] {
		odd = odd || !ordinary.MatchString(a)
		q := syscall.EscapeArg(a)
		if q == a && strings.ContainsAny(a, "&^()") {
			q = `"` + a + `"`
		}
		line += " " + q
	}
	if e := strings.ToLower(filepath.Ext(unix.FromNative(args[0]))); e != ".cmd" && e != ".bat" || !odd {
		return ""
	}
	return line + `"`
}

// runProgram starts a tool in the folder of Windows itself, where no other
// account can put anything. It has no settings of a project above it. What the
// tool started ends with it when its time is up: npm.cmd is a shell that
// starts node.exe.
func runProgram(ctx context.Context, argv, env []string, out io.Writer) error {
	args := make([]string, len(argv))
	for i, a := range argv {
		if option, p, ok := strings.Cut(a, "=/"); ok && strings.HasPrefix(option, "--") {
			args[i] = option + "=" + native("/"+p)
		} else {
			args[i] = native(a)
		}
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = unix.Native(systemFolder())
	cmd.Env = childEnv(env)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CmdLine: batchLine(args)}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = toolWaitDelay
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(job)
	kill := cmd.Cancel
	cmd.Cancel = func() error {
		windows.TerminateJobObject(job, 1)
		return kill()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); err == nil {
		windows.AssignProcessToJobObject(job, p)
		windows.CloseHandle(p)
	}
	return cmd.Wait()
}

// toolText is what a tool said: lines end as on Unix, and a line that is a
// full path is written as sch does.
func toolText(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = unix.FromNative(l)
	}
	return strings.Join(lines, "\n")
}

const envPrograms, exeSuffix = "/Scripts/", ".exe"

// pythonPrefixes: python.exe lies in the folder itself, pip.exe in Scripts.
func pythonPrefixes(d string) []string {
	d = filepath.Clean(d)
	if strings.EqualFold(filepath.Base(d), "Scripts") {
		return []string{filepath.Dir(d)}
	}
	return []string{d}
}

// A program made with Python can bring that file along without a python.exe.
func python39(p string) string { return p + "/python39.dll" }

func anyPython(p string) string { return p + "/python.exe" }

// The first start after the machine's takes long: Windows looks through each
// file of the program. 5 s were too few for cargo by way of rustup (MEASURED).
const toolTimeout = 20 * time.Second

// composerArchive is the composer.phar that a composer.bat starts from its own
// folder, as the installer of Composer makes it.
func composerArchive(r *trust.Resolver, path string) string {
	for _, p := range programFiles(path) {
		f, err := r.Peek(p, 1024)
		if err != nil {
			continue
		}
		if strings.EqualFold(filepath.Ext(p), ".bat") && strings.Contains(strings.ToLower(string(f.Head)), "%~dp0composer.phar") {
			return filepath.Join(filepath.Dir(p), "composer.phar")
		}
		return p
	}
	return path
}

func inLib(p, name string) string { return p + "/Lib/" + name }

func init() {
	homePythons = []string{
		"AppData/Local/Programs/Python/Python3*", "AppData/Local/Python/pythoncore-3*", "AppData/Roaming/Python/Python3*",
		".pyenv/pyenv-win/versions/*", "scoop/apps/python*/current", "AppData/Local/mise/installs/python/*",
		"AppData/Roaming/uv/python/*", "AppData/Roaming/uv/tools/*",
		"pipx/venvs/*", "pipx/shared", ".local/pipx/venvs/*", ".local/pipx/shared", "AppData/Local/pipx/pipx/venvs/*", "AppData/Local/pipx/pipx/shared",
		".virtualenvs/*", ".venvs/*", ".venv", "venv", "AppData/Local/pypoetry/Cache/virtualenvs/*",
		"miniconda3", "miniconda3/envs/*", "anaconda3", "anaconda3/envs/*", "miniforge3", "miniforge3/envs/*",
		"AppData/Local/miniconda3", "AppData/Local/miniconda3/envs/*", "AppData/Local/anaconda3", "AppData/Local/miniforge3",
	}
	hostPythons = []string{
		globQuote.Replace(programFolder()) + "/Python3*", "/C/Python3*", "/C/tools/Python3*", "/C/tools/miniconda3",
		programData() + "/miniconda3", programData() + "/anaconda3", programData() + "/miniforge3",
	}
	// In a folder of site-packages for the account alone, no Lib is above it.
	pipNames = []string{
		"site-packages/pip-26.0*-info", "../site-packages/pip-26.0*-info",
		"ensurepip/_bundled/pip-26.0*.whl", "site-packages/virtualenv/seed/wheels/embed/pip-26.0*.whl",
	}
}

func defaultSysDirs() *sysDirs {
	node := programFolder() + "/nodejs"
	return &sysDirs{etcXDG: "/etc/xdg", binDirs: []string{node, systemFolder()}, npmBins: []string{node + "/npm"}, pnpmDirs: []string{node}}
}

// PlacesOf: which variable a tool follows was MEASURED (Process Monitor,
// 2026-12-29). pip and Poetry ask Windows for the folder, which follows
// USERPROFILE and not APPDATA.
func PlacesOf(home string, env map[string]string) Places {
	folder := func(name, usual string) string {
		if v := env[name]; v != "" {
			return cleanAbsEnv(v)
		}
		return usual
	}
	in := func(dir string, more ...string) string {
		if dir == "" {
			return ""
		}
		return filepath.Join(append([]string{dir}, more...)...)
	}
	data, own := folder("APPDATA", roaming(home)), folder("LOCALAPPDATA", local(home))
	asked := data
	if known := knownFolder(windows.FOLDERID_RoamingAppData, ""); home != "" && within(known, home) {
		asked = known
	}
	p := Places{
		Pnpm: in(own, "pnpm", "config"), UV: in(data, "uv"), Go: in(data, "go"), Composer: in(data, "Composer"),
		NuGet: in(data, "NuGet"), Pip: in(asked, "pip"), Poetry: in(asked, "pypoetry"),
	}
	if h := cleanAbsEnv(env["HOME"]); h != home {
		p.Home = h
		if h == "" {
			p.HomeAway = env["HOME"]
		}
	}
	for _, name := range []string{"CARGO_HOME", "COMPOSER_HOME", "GRADLE_USER_HOME", "XDG_CONFIG_HOME"} {
		if env[name] != "" && cleanAbsEnv(env[name]) == "" {
			p.Far = append(p.Far, name)
		}
	}
	return p
}

// pythonCmd is the usual name of Python.
const pythonCmd = "python"
