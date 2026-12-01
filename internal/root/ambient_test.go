//go:build linux || darwin

package root

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// R4-2, rules 1.4 and 2.1: root's code may use nothing that reads its
// environment or working directory, resolves a relative path, or starts a
// process, unless a reviewer allowed that one use here. This is default deny,
// not a list of banned names:
//
//   - The packages are the import graph of cmd/sch (go list -deps), for linux
//     and darwin: every package compiled into sch, the root half of cmd/sch
//     and any package added later included. The binary root runs is the whole
//     of sch.
//   - Each package is type-checked (go/types, with the export data go list
//     built), so every identifier is resolved to its object whatever the
//     import name, dot-import, method value, method expression or embedding.
//   - Every identifier used from a watched package (watchedPkgs) must have an
//     entry in ambientAllow, with a one-line reason and, where it matters, the
//     functions it may appear in. Every other import must be a reviewed pure
//     package (purePkgs).
//   - A function whose string parameter names a path, and that takes no
//     directory descriptor before it, resolves that path against the working
//     directory when it is relative: each call must pass a constant absolute
//     path, or sit in a function its entry names. A constant directory
//     descriptor (AT_FDCWD) is refused everywhere.
//
// The behavioural test (cmd/sch TestRootApplyIgnoresAmbientInput: a hostile
// environment, including every upper-case name in the sources, and a hostile
// working directory change nothing root writes) stays the primary guard; this
// one fails at review time, before a test has to happen to exercise the code.

const modulePath = "github.com/echennells/supply-chain-hardening"

// rootSideFloor must all be in the graph: a CONTROL against a graph computed
// wrongly or packages silently lost.
var rootSideFloor = []string{"cmd/sch", "internal/plan", "internal/proc", "internal/report", "internal/root", "internal/safefs", "internal/trust", "internal/wrapper"}

// watchedPkgs: every identifier used from one of these needs an ambientAllow
// entry. The value is the key prefix.
var watchedPkgs = map[string]string{
	"os":                    "os",
	"os/exec":               "exec",
	"os/user":               "user",
	"os/signal":             "signal",
	"syscall":               "syscall",
	"golang.org/x/sys/unix": "unix",
	"path/filepath":         "filepath",
	"io/ioutil":             "ioutil",
	"runtime":               "runtime",
	"runtime/debug":         "debug",
	"time":                  "time",
	"unsafe":                "unsafe",
	"reflect":               "reflect",
	"plugin":                "plugin",
	"net":                   "net",
	"net/http":              "http",
	"crypto/x509":           "x509",
	"testing":               "testing",
}

// purePkgs may be imported by root's code without a per-identifier review:
// none reads the environment or the working directory, opens a path, or starts
// a process. Any import in neither list fails.
var purePkgs = map[string]string{
	"bufio":           "buffered I/O over a reader or writer it is given",
	"bytes":           "byte-slice functions",
	"context":         "cancellation values",
	"crypto/rand":     "the kernel's random source (getrandom); no path, no environment",
	"crypto/sha256":   "hashing",
	"encoding/binary": "byte-order decoding",
	"encoding/hex":    "hex encoding",
	"encoding/json":   "JSON over values it is given",
	"errors":          "error values",
	"flag":            "parses the argument slice it is given (FlagSet only: flag.Parse would read os.Args, an os identifier)",
	"fmt":             "formatting to a writer it is given",
	"io":              "interfaces and copying between values it is given",
	"io/fs":           "file mode and error values; it opens nothing by itself",
	"regexp":          "regular expressions",
	"slices":          "slice functions",
	"sort":            "sorting",
	"strconv":         "number formatting",
	"strings":         "string functions",
	"sync":            "locks and once-values",
	"unicode/utf8":    "UTF-8 decoding",
}

// allow is one reviewed use.
type allow struct {
	why       string   // one line: why root may use it
	in        []string // where: a package ("internal/proc") or a function ("cmd/sch.sudoRootApply"); none: any
	cwdPath   int      // the 1-based argument resolved against the working directory when relative
	varPathIn []string // functions where that argument may be a variable; why says why it is absolute there
	notPath   bool     // its path-named string parameter names no file
	constArg  int      // a 1-based argument that must be a compile-time constant
}

// Reasons shared by many entries.
const (
	whyErrno  = "an errno value an error is compared with"
	whyFlag   = "a flag or constant for a descriptor-based call"
	whyAt     = "relative to a directory descriptor the trust walk opened (a constant descriptor is refused below)"
	whyFD     = "acts on a descriptor already opened and judged"
	whyFile   = "an *os.File over a descriptor already opened and judged"
	whyString = "string handling only; it resolves nothing"
	whyStat   = "a field of an fstat/fstatfs/getrlimit result"
	whyCmd    = "the one child process root starts (proc), or sudo started by the user half"
	whyMain   = "the process's own arguments and standard streams, handed to run()"
	whyVer    = "the version line: build facts compiled into the binary"
)

// Where the uses that matter may be.
var (
	inProc    = []string{"internal/proc"}
	inCmdProc = []string{"internal/proc", "cmd/sch.sudoRootApply"}
	inMain    = []string{"cmd/sch.main"}
	inVer     = []string{"cmd/sch.versionLine"}
	inDarwinR = []string{"internal/trust.readLinkFD"}
)

// ambientAllow is the reviewed list. Keys: <prefix>.<Name> for a package-level
// object, <prefix>.<Type>.<Name> for a field or method (<prefix>.(*T).<Name>
// for a pointer method), <prefix>.<Type>.* for every data field of a struct.
var ambientAllow = map[string]allow{
	// The process itself.
	"os.Geteuid": {why: "the process's own effective uid"},
	"os.Getegid": {why: "the process's own effective gid"},
	"os.Getpid":  {why: "a number in a 0600 copy's name", in: []string{"internal/safefs.CopyBeside"}},
	"os.Args":    {why: whyMain, in: inMain},
	"os.Exit":    {why: whyMain, in: inMain},
	"os.Stdin":   {why: whyMain, in: inMain},
	"os.Stdout":  {why: whyMain, in: inMain},
	"os.Stderr":  {why: whyMain, in: inMain},
	"os.Getenv":  {why: "SUDO_UID, DOAS_USER, PKEXEC_UID only pick sch apply's refusal under sudo (decision 1); nothing is taken from them", in: []string{"cmd/sch.cmdApply"}},
	"os.Chdir":   {why: `root changes to "/" first (I-b); the path must be the constant "/"`, in: []string{"cmd/sch.both", "cmd/sch.cmdRootApply"}, cwdPath: 1},
	"os.Executable": {why: "the kernel's record of the running binary (Linux /proc/self/exe; macOS the exec path, made absolute from the start directory); the trust walk then judges that path for root, and on Linux it must be the running inode",
		in: []string{"internal/root.SelfExe", "cmd/sch.(package)"}},
	"os.Open": {why: `/proc/self/fd and /dev/fd listings (constant paths); the user half's --plan, opened as the user (both() refuses --plan as root)`,
		in: []string{"internal/proc.markListed", "internal/proc.sanitizeFDs", "cmd/sch.userHalf"}, cwdPath: 1, varPathIn: []string{"cmd/sch.userHalf"}},
	"os.NewFile":              {why: "wraps a descriptor already opened and judged; its name is a label"},
	"os.File":                 {why: whyFile},
	"os.(*File).Close":        {why: whyFile},
	"os.(*File).Fd":           {why: whyFile},
	"os.(*File).ReadAt":       {why: whyFile},
	"os.(*File).Readdirnames": {why: whyFile},
	"os.(*File).Sync":         {why: whyFile},
	"os.(*File).Truncate":     {why: whyFile},
	"os.(*File).Write":        {why: whyFile},
	"os.(*File).WriteAt":      {why: whyFile},

	// Child processes: exactly two places.
	"exec.Command": {why: "sudo, run by the user half at the absolute host path ResolveExec returned (no PATH search)",
		in: []string{"cmd/sch.sudoRootApply"}, cwdPath: 1, varPathIn: []string{"cmd/sch.sudoRootApply"}},
	"exec.CommandContext": {why: "proc's child: Linux /proc/self/fd/3 (the judged descriptor), macOS the judged binary's absolute host path",
		in: []string{"internal/proc.command"}, cwdPath: 2, varPathIn: []string{"internal/proc.command"}},
	"exec.Cmd":                      {why: whyCmd, in: inCmdProc},
	"exec.(*Cmd).Run":               {why: whyCmd, in: inCmdProc},
	"exec.Cmd.Args":                 {why: whyCmd, in: inCmdProc},
	"exec.Cmd.Dir":                  {why: whyCmd + `; set to "/"`, in: inCmdProc},
	"exec.Cmd.Env":                  {why: whyCmd + "; a fixed environment", in: inCmdProc},
	"exec.Cmd.ExtraFiles":           {why: "passes the judged descriptor as the child's fd 3", in: []string{"internal/proc.command"}},
	"exec.Cmd.Stdin":                {why: whyCmd, in: inCmdProc},
	"exec.Cmd.Stdout":               {why: whyCmd, in: inCmdProc},
	"exec.Cmd.Stderr":               {why: whyCmd, in: inCmdProc},
	"exec.Cmd.SysProcAttr":          {why: "a new session and a parent-death signal", in: []string{"internal/proc.command"}},
	"exec.Cmd.WaitDelay":            {why: "bounds how long a killed child's pipes are waited for", in: inProc},
	"exec.ErrWaitDelay":             {why: "the error WaitDelay gives", in: inProc},
	"syscall.SysProcAttr":           {why: "a new session and a parent-death signal", in: []string{"internal/proc.command"}},
	"syscall.SysProcAttr.Setsid":    {why: "the child gets no controlling terminal", in: []string{"internal/proc.command"}},
	"syscall.SysProcAttr.Pdeathsig": {why: "the child never outlives root-apply", in: []string{"internal/proc.command"}},
	"syscall.SIGKILL":               {why: "the parent-death signal", in: []string{"internal/proc.command"}},
	"runtime.LockOSThread":          {why: "keeps Pdeathsig tied to the thread that started the child", in: inProc},
	"runtime.UnlockOSThread":        {why: "pairs with LockOSThread", in: inProc},

	// Signals stop root-apply between steps.
	"signal.NotifyContext": {why: "a signal cancels the run between steps (I5)", in: []string{"cmd/sch.rootHalf"}},
	"syscall.SIGINT":       {why: "stops the run between steps", in: []string{"cmd/sch.rootHalf"}},
	"syscall.SIGTERM":      {why: "stops the run between steps", in: []string{"cmd/sch.rootHalf"}},
	"syscall.SIGHUP":       {why: "stops the run between steps", in: []string{"cmd/sch.rootHalf"}},

	// The account database (a static build reads /etc/passwd; never $HOME).
	"user.LookupId":     {why: "a uid's passwd home from the account database; user.Current would fall back to $HOME and is not allowed", in: []string{"cmd/sch.passwdHome"}},
	"user.User.HomeDir": {why: "that passwd home", in: []string{"cmd/sch.passwdHome"}},

	// Build facts.
	"runtime.GOOS":             {why: whyVer, in: inVer},
	"runtime.GOARCH":           {why: whyVer, in: inVer},
	"runtime.Version":          {why: whyVer, in: inVer},
	"debug.ReadBuildInfo":      {why: whyVer, in: inVer},
	"debug.BuildInfo.Settings": {why: whyVer, in: inVer},
	"debug.BuildSetting.Key":   {why: whyVer, in: inVer},
	"debug.BuildSetting.Value": {why: whyVer, in: inVer},

	// Time.
	"time.Second": {why: "a duration constant"},
	"time.Now":    {why: "the wall clock, for a 0600 copy's name", in: []string{"internal/safefs.CopyBeside"}},
	"time.Time.Format": {why: "renders the copy's timestamp in the local zone, which Go takes from $TZ (a zone name or file): a caller's TZ can shift that timestamp in the name and nothing else",
		in: []string{"internal/safefs.CopyBeside"}},

	// Path strings.
	"filepath.Base":  {why: whyString, notPath: true},
	"filepath.Clean": {why: whyString, notPath: true},
	"filepath.Dir":   {why: whyString, notPath: true},
	"filepath.Join":  {why: whyString},

	// Raw syscalls (macOS freadlink).
	"syscall.Syscall": {why: "freadlink(2), syscall 551, on the link's own descriptor (macOS 13+); the number must be a constant", in: inDarwinR, constArg: 1},
	"unsafe.Pointer":  {why: "the buffer freadlink(2) fills", in: inDarwinR},
	"syscall.ENOSYS":  {why: whyErrno},
	"unix.Sysctl":     {why: "kern.osrelease, to know whether freadlink exists; a sysctl name, not a path", in: []string{"internal/trust"}, notPath: true},

	// Paths resolved against the working directory: constant absolute only.
	"unix.Open": {why: "the resolver's root; trust.Open refuses a relative one (System passes \"/\")",
		in: []string{"internal/trust.Open"}, cwdPath: 1, varPathIn: []string{"internal/trust.Open"}},
	"unix.Stat": {why: "/proc/self/exe, the running inode", in: []string{"internal/root.runningExe"}, cwdPath: 1},

	// Descriptor-relative calls.
	"unix.Openat":      {why: whyAt},
	"unix.Fstatat":     {why: whyAt},
	"unix.Readlinkat":  {why: whyAt},
	"unix.Unlinkat":    {why: whyAt},
	"unix.Mkdirat":     {why: whyAt},
	"unix.Renameat":    {why: whyAt},
	"unix.Renameat2":   {why: whyAt},
	"unix.RenameatxNp": {why: whyAt},
	"unix.Linkat":      {why: whyAt},
	"unix.Faccessat":   {why: whyAt},

	// Descriptor calls.
	"unix.Close":      {why: whyFD},
	"unix.Fstat":      {why: whyFD},
	"unix.Fstatfs":    {why: whyFD},
	"unix.Fsync":      {why: whyFD},
	"unix.Fchmod":     {why: whyFD + " (a file this process created, or one the hard-link rule allows)"},
	"unix.Fchown":     {why: whyFD + " (a file this process created, or one the hard-link rule allows)"},
	"unix.Flock":      {why: whyFD + " (root's lock file)"},
	"unix.FcntlInt":   {why: whyFD + " (close-on-exec, dup)"},
	"unix.Fgetxattr":  {why: whyFD + " (macOS: its ACL)"},
	"unix.CloseRange": {why: "marks inherited descriptors close-on-exec", in: inProc},
	"unix.Getrlimit":  {why: "the open-file limit, to mark descriptors close-on-exec", in: inProc},
	"unix.Rlimit":     {why: whyStat, in: inProc},
	"unix.Stat_t":     {why: whyStat},
	"unix.Statfs_t":   {why: whyStat},
	"unix.Stat_t.*":   {why: whyStat},
	"unix.Statfs_t.*": {why: whyStat},
	"unix.Rlimit.*":   {why: whyStat},

	// Flags and constants.
	"unix.O_RDONLY": {why: whyFlag}, "unix.O_WRONLY": {why: whyFlag}, "unix.O_RDWR": {why: whyFlag},
	"unix.O_CREAT": {why: whyFlag}, "unix.O_EXCL": {why: whyFlag}, "unix.O_NOFOLLOW": {why: whyFlag},
	"unix.O_NONBLOCK": {why: whyFlag}, "unix.O_NOCTTY": {why: whyFlag}, "unix.O_CLOEXEC": {why: whyFlag},
	"unix.O_DIRECTORY": {why: whyFlag}, "unix.O_PATH": {why: whyFlag}, "unix.O_SYMLINK": {why: whyFlag},
	"unix.AT_SYMLINK_NOFOLLOW": {why: whyFlag}, "unix.AT_REMOVEDIR": {why: whyFlag}, "unix.AT_EACCESS": {why: whyFlag},
	"unix.W_OK": {why: whyFlag}, "unix.X_OK": {why: whyFlag},
	"unix.RENAME_NOREPLACE": {why: whyFlag}, "unix.RENAME_EXCL": {why: whyFlag},
	"unix.LOCK_EX": {why: whyFlag}, "unix.LOCK_NB": {why: whyFlag},
	"unix.F_SETFD": {why: whyFlag}, "unix.FD_CLOEXEC": {why: whyFlag}, "unix.F_DUPFD_CLOEXEC": {why: whyFlag},
	"unix.CLOSE_RANGE_CLOEXEC": {why: whyFlag}, "unix.RLIMIT_NOFILE": {why: whyFlag},
	"unix.S_IFMT": {why: whyFlag}, "unix.S_IFDIR": {why: whyFlag}, "unix.S_IFREG": {why: whyFlag}, "unix.S_IFLNK": {why: whyFlag},
	"unix.ST_NOSUID": {why: whyFlag}, "unix.MNT_NOSUID": {why: whyFlag},

	// Errnos.
	"unix.EACCES": {why: whyErrno}, "unix.EBADF": {why: whyErrno}, "unix.EBUSY": {why: whyErrno},
	"unix.EEXIST": {why: whyErrno}, "unix.EINVAL": {why: whyErrno}, "unix.EISDIR": {why: whyErrno},
	"unix.ELOOP": {why: whyErrno}, "unix.ENOATTR": {why: whyErrno}, "unix.ENOENT": {why: whyErrno},
	"unix.ENOSYS": {why: whyErrno}, "unix.ENOTDIR": {why: whyErrno}, "unix.ENOTSUP": {why: whyErrno},
	"unix.EPERM": {why: whyErrno}, "unix.EWOULDBLOCK": {why: whyErrno},
}

// pathParam and fdParam classify parameters by name: x/sys and os name them
// consistently (path, name, oldpath, dir, link; dirfd, fd, olddirfd, pathfd).
var (
	pathParam = regexp.MustCompile(`(?i)(path|name|dir|file|target|link|^from$|^to$)`)
	fdParam   = regexp.MustCompile(`(?i)fd$`)
)

// use is one identifier from a watched package, where it is used.
type use struct{ key, scope, pos string }

// scanner type-checks packages against go list's export data.
type scanner struct {
	fset    *token.FileSet
	imp     types.Importer
	sizes   types.Sizes
	owners  map[*types.Var]string
	scanned map[string]bool // package scopes indexed for field owners
}

func newScanner(exports map[string]string, goarch string) *scanner {
	fset := token.NewFileSet()
	lookup := func(path string) (io.ReadCloser, error) {
		f := exports[path]
		if f == "" {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(f)
	}
	return &scanner{fset: fset, imp: importer.ForCompiler(fset, "gc", lookup), sizes: types.SizesFor("gc", goarch),
		owners: map[*types.Var]string{}, scanned: map[string]bool{}}
}

// rel is a module package's path below the module ("internal/root").
func rel(pkgPath string) string { return strings.TrimPrefix(pkgPath, modulePath+"/") }

// funcScope names the top-level declaration a node sits in.
func funcScope(d ast.Decl) string {
	fd, ok := d.(*ast.FuncDecl)
	if !ok {
		return "(package)"
	}
	if fd.Recv != nil && len(fd.Recv.List) == 1 {
		t := fd.Recv.List[0].Type
		if s, ok := t.(*ast.StarExpr); ok {
			t = s.X
		}
		if ix, ok := t.(*ast.IndexExpr); ok {
			t = ix.X
		}
		if id, ok := t.(*ast.Ident); ok {
			return id.Name + "." + fd.Name.Name
		}
	}
	return fd.Name.Name
}

// fieldOwner names the struct type in a watched package that declares v.
func (s *scanner) fieldOwner(v *types.Var) string {
	pkg := v.Pkg()
	if !s.scanned[pkg.Path()] {
		s.scanned[pkg.Path()] = true
		for _, n := range pkg.Scope().Names() {
			tn, ok := pkg.Scope().Lookup(n).(*types.TypeName)
			if !ok {
				continue
			}
			st, ok := tn.Type().Underlying().(*types.Struct)
			if !ok {
				continue
			}
			for i := 0; i < st.NumFields(); i++ {
				s.owners[st.Field(i)] = n
			}
		}
	}
	if o, ok := s.owners[v]; ok {
		return o
	}
	return "?"
}

// key names a watched object, or "" if obj is not from a watched package.
func (s *scanner) key(obj types.Object) string {
	if obj == nil || obj.Pkg() == nil {
		return ""
	}
	prefix, ok := watchedPkgs[obj.Pkg().Path()]
	if !ok {
		return ""
	}
	switch o := obj.(type) {
	case *types.Func:
		if recv := o.Type().(*types.Signature).Recv(); recv != nil {
			t := recv.Type()
			star := ""
			if p, ok := t.(*types.Pointer); ok {
				t, star = p.Elem(), "*"
			}
			name := "?"
			if n, ok := t.(*types.Named); ok {
				name = n.Obj().Name()
			}
			if star != "" {
				return prefix + ".(*" + name + ")." + o.Name()
			}
			return prefix + "." + name + "." + o.Name()
		}
	case *types.Var:
		if o.IsField() {
			return prefix + "." + s.fieldOwner(o) + "." + o.Name()
		}
	}
	return prefix + "." + obj.Name()
}

// lookupAllow finds the entry for key (a field may be covered by Type.*).
func lookupAllow(key string, obj types.Object) (allow, bool) {
	if a, ok := ambientAllow[key]; ok {
		return a, true
	}
	if v, ok := obj.(*types.Var); ok && v.IsField() {
		if i := strings.LastIndex(key, "."); i > 0 {
			a, ok := ambientAllow[key[:i]+".*"]
			return a, ok
		}
	}
	return allow{}, false
}

func allowedIn(a allow, scope string) bool {
	if len(a.in) == 0 {
		return true
	}
	return inScope(a.in, scope)
}

func inScope(list []string, scope string) bool {
	for _, w := range list {
		if w == scope || strings.HasPrefix(scope, w+".") {
			return true
		}
	}
	return false
}

// pathParams returns the 1-based indexes of fn's string parameters that name a
// path resolved against the working directory (no directory descriptor
// before them), and of int parameters that are directory descriptors for a
// path after them.
func pathParams(fn *types.Func) (cwd, dirfd []int) {
	sig := fn.Type().(*types.Signature)
	ps := sig.Params()
	sawFD := -1
	for i := 0; i < ps.Len(); i++ {
		p := ps.At(i)
		t := p.Type()
		if sl, ok := t.(*types.Slice); ok && sig.Variadic() && i == ps.Len()-1 {
			t = sl.Elem()
		}
		b, ok := t.Underlying().(*types.Basic)
		if !ok {
			continue
		}
		switch {
		case b.Info()&types.IsInteger != 0 && fdParam.MatchString(p.Name()):
			sawFD = i
		case b.Kind() == types.String && pathParam.MatchString(p.Name()):
			if sawFD >= 0 {
				dirfd = append(dirfd, sawFD+1)
				sawFD = -1
			} else {
				cwd = append(cwd, i+1)
			}
		}
	}
	return cwd, dirfd
}

func (s *scanner) constValue(info *types.Info, e ast.Expr) constant.Value {
	if tv, ok := info.Types[e]; ok {
		return tv.Value
	}
	return nil
}

// check type-checks one package's files and returns what breaks the rule, and
// every watched use (for SCH_AMBIENT_DUMP).
func (s *scanner) check(pkgPath string, files []*ast.File) (hits []string, uses []use, err error) {
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: s.imp, Sizes: s.sizes}
	if _, err := conf.Check(pkgPath, s.fset, files, info); err != nil {
		return nil, nil, fmt.Errorf("type-checking %s: %v", pkgPath, err)
	}
	r := rel(pkgPath)
	for _, f := range files {
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if strings.HasPrefix(c.Text, "//go:linkname") {
					hits = append(hits, fmt.Sprintf("%s: //go:linkname reaches code past this check", s.fset.Position(c.Pos())))
				}
			}
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			pos := s.fset.Position(imp.Pos())
			if imp.Name != nil && imp.Name.Name == "." {
				hits = append(hits, fmt.Sprintf("%s: dot-import of %q", pos, path))
			}
			_, watched := watchedPkgs[path]
			_, pure := purePkgs[path]
			if !watched && !pure && !strings.HasPrefix(path, modulePath+"/") {
				hits = append(hits, fmt.Sprintf("%s: import %q is not reviewed: add it to purePkgs (with why) or watchedPkgs", pos, path))
			}
		}
		for _, d := range f.Decls {
			scope := r + "." + funcScope(d)
			called := map[*ast.Ident]*ast.CallExpr{}
			ast.Inspect(d, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					switch fun := ast.Unparen(call.Fun).(type) {
					case *ast.Ident:
						called[fun] = call
					case *ast.SelectorExpr:
						called[fun.Sel] = call
					}
				}
				return true
			})
			ast.Inspect(d, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				obj := info.Uses[id]
				k := s.key(obj)
				if k == "" {
					return true
				}
				pos := s.fset.Position(id.Pos()).String()
				uses = append(uses, use{k, scope, pos})
				a, ok := lookupAllow(k, obj)
				if !ok {
					hits = append(hits, fmt.Sprintf("%s: %s (in %s) is not on the reviewed list", pos, k, scope))
					return true
				}
				if !allowedIn(a, scope) {
					hits = append(hits, fmt.Sprintf("%s: %s is allowed only in %v, not in %s", pos, k, a.in, scope))
				}
				fn, isFunc := obj.(*types.Func)
				if !isFunc {
					return true
				}
				cwd, dirfd := pathParams(fn)
				if len(cwd) > 0 && a.cwdPath == 0 && !a.notPath {
					hits = append(hits, fmt.Sprintf("%s: %s takes a path relative to the working directory (argument %v): its entry must say cwdPath or notPath", pos, k, cwd))
				}
				call := called[id]
				if call == nil {
					if a.cwdPath > 0 || a.constArg > 0 || len(dirfd) > 0 {
						hits = append(hits, fmt.Sprintf("%s: %s used as a value: its arguments cannot be checked", pos, k))
					}
					return true
				}
				arg := func(i int) ast.Expr {
					if i >= 1 && i <= len(call.Args) {
						return call.Args[i-1]
					}
					return nil
				}
				if a.cwdPath > 0 {
					// A constant must be absolute everywhere; a variable only
					// where its entry says why it is.
					v := s.constValue(info, arg(a.cwdPath))
					abs := v != nil && v.Kind() == constant.String && strings.HasPrefix(constant.StringVal(v), "/")
					if (v != nil && !abs) || (v == nil && !inScope(a.varPathIn, scope)) {
						hits = append(hits, fmt.Sprintf("%s: %s with a path that is not a constant absolute path (in %s)", pos, k, scope))
					}
				}
				if a.constArg > 0 && s.constValue(info, arg(a.constArg)) == nil {
					hits = append(hits, fmt.Sprintf("%s: %s argument %d must be a constant", pos, k, a.constArg))
				}
				for _, i := range dirfd {
					if s.constValue(info, arg(i)) != nil {
						hits = append(hits, fmt.Sprintf("%s: %s with a constant directory descriptor (AT_FDCWD resolves against the working directory)", pos, k))
					}
				}
				return true
			})
		}
	}
	return hits, uses, nil
}

// listedPkg is what the scan reads from go list -json.
type listedPkg struct {
	ImportPath, Dir, Export                                             string
	GoFiles, CgoFiles, CFiles, CXXFiles, MFiles, HFiles, FFiles, SFiles []string
	SwigFiles, SwigCXXFiles, SysoFiles                                  []string
	Error                                                               *struct{ Err string }
	Module                                                              *struct{ Path string }
}

// goTool is the go command of the toolchain this test was built with, so its
// export data matches this go/types.
func goTool(t *testing.T) string {
	if p := filepath.Join(runtime.GOROOT(), "bin", "go"); fileExists(p) {
		return p
	}
	p, err := exec.LookPath("go")
	if err != nil {
		t.Fatal("the go command is needed to list the packages root runs (go list): " + err.Error())
	}
	return p
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// moduleRoot is the directory holding this module's go.mod.
func moduleRoot(t *testing.T) string {
	dir, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil || !bytes.Contains(b, []byte("module "+modulePath+"\n")) {
		t.Fatalf("CONTROL: %s is not this module's root: %v", dir, err)
	}
	return dir
}

// rootSidePackages lists cmd/sch and every package it imports, for goos, with
// export data built for each.
func rootSidePackages(t *testing.T, modRoot, goos string) []listedPkg {
	cmd := exec.Command(goTool(t), "list", "-deps", "-export", "-json", "./cmd/sch")
	cmd.Dir = modRoot
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOWORK=off", "GOTOOLCHAIN=local")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list for %s: %v\n%s", goos, err, errb.String())
	}
	var pkgs []listedPkg
	dec := json.NewDecoder(&out)
	for {
		var p listedPkg
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("go list output: %v", err)
		}
		if p.Error != nil {
			t.Fatalf("go list %s: %s", p.ImportPath, p.Error.Err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

// checkPackageSet returns what is wrong with the set of module packages: one
// of the floor missing, a test helper compiled into sch, a package with no Go
// file or with files the type-checker cannot see.
func checkPackageSet(mod []listedPkg) []string {
	var probs []string
	have := map[string]bool{}
	for _, p := range mod {
		r := rel(p.ImportPath)
		have[r] = true
		if len(p.GoFiles) == 0 {
			probs = append(probs, r+": no Go files scanned")
		}
		for _, other := range [][]string{p.CgoFiles, p.CFiles, p.CXXFiles, p.MFiles, p.HFiles, p.FFiles, p.SFiles, p.SwigFiles, p.SwigCXXFiles, p.SysoFiles} {
			if len(other) > 0 {
				probs = append(probs, fmt.Sprintf("%s: non-Go source %v is past this check", r, other))
			}
		}
		if r == "internal/testfs" {
			probs = append(probs, "internal/testfs (a test helper) is compiled into sch")
		}
	}
	for _, f := range rootSideFloor {
		if !have[f] {
			probs = append(probs, f+": missing from the package set")
		}
	}
	return probs
}

func TestRootSideReadsNoEnvironmentOrCwd(t *testing.T) {
	modRoot := moduleRoot(t)
	used := map[string]bool{}
	dump := map[string]map[string]bool{}
	scanners := map[string]*scanner{}
	mods := map[string][]listedPkg{}
	for _, goos := range []string{"linux", "darwin"} {
		pkgs := rootSidePackages(t, modRoot, goos)
		exports := map[string]string{}
		var mod []listedPkg
		for _, p := range pkgs {
			exports[p.ImportPath] = p.Export
			if p.Module != nil && p.Module.Path == modulePath {
				mod = append(mod, p)
			}
		}
		for _, prob := range checkPackageSet(mod) {
			t.Errorf("%s: %s", goos, prob)
		}
		s := newScanner(exports, runtime.GOARCH)
		scanners[goos], mods[goos] = s, mod
		files := 0
		for _, p := range mod {
			var fs []*ast.File
			for _, name := range p.GoFiles {
				f, err := parser.ParseFile(s.fset, filepath.Join(p.Dir, name), nil, parser.ParseComments)
				if err != nil {
					t.Fatal(err)
				}
				fs = append(fs, f)
			}
			files += len(fs)
			hits, uses, err := s.check(p.ImportPath, fs)
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range hits {
				t.Errorf("%s: %s", goos, h)
			}
			for _, u := range uses {
				used[u.key] = true
				if dump[u.key] == nil {
					dump[u.key] = map[string]bool{}
				}
				dump[u.key][u.scope] = true
			}
		}
		t.Logf("%s: %d module packages, %d files scanned", goos, len(mod), files)
	}
	if os.Getenv("SCH_AMBIENT_DUMP") != "" {
		var keys []string
		for k := range dump {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			var sc []string
			for s := range dump[k] {
				sc = append(sc, s)
			}
			sort.Strings(sc)
			t.Logf("USE %s %s", k, strings.Join(sc, " "))
		}
	}
	for k := range ambientAllow {
		if !used[k] && !strings.HasSuffix(k, ".*") {
			t.Errorf("%s is on the reviewed list but nothing uses it: remove it", k)
		}
	}
	// The controls test the checker, not a platform: they type-check against
	// the linux export data on every host (syscall.Getcwd, review 4's A02,
	// exists only there).
	t.Run("CONTROL", func(t *testing.T) { ambientControls(t, scanners["linux"], mods["linux"]) })
}

// ambientControls drives the real checker: each case below must be refused
// with the reason given (the review-4 bypasses A01-A13, review 3's N11a-d, and
// the path-argument rules), the allowed shapes must pass, and the package-set
// check must notice lost packages (review 4's A14, A15).
func ambientControls(t *testing.T, s *scanner, mod []listedPkg) {
	m := modulePath + "/"
	cases := []struct{ id, pkg, src, want string }{
		{"A00", m + "internal/root", "package root\nimport \"os\"\nvar _ = os.Getenv(\"SCH_POC4\")\n", "os.Getenv is allowed only in"},
		{"A01", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nvar poc4Env = unix.Environ()\n", "unix.Environ (in internal/trust.(package)) is not on the reviewed list"},
		{"A02", m + "internal/safefs", "package safefs\nimport \"syscall\"\nfunc poc4() int { b := make([]byte, 4096); n, _ := syscall.Getcwd(b); return n }\n", "syscall.Getcwd"},
		{"A03", m + "internal/root", "package root\nimport \"golang.org/x/sys/unix\"\nfunc poc4() int { b := make([]byte, 4096); n, _ := unix.Getcwd(b); return n }\n", "unix.Getcwd"},
		{"A04", m + "internal/root", "package root\nimport \"syscall\"\nfunc poc4(fd int) error { return syscall.Fchdir(fd) }\n", "syscall.Fchdir"},
		{"A05", m + "internal/root", "package root\nimport \"os\"\nfunc poc4(f *os.File) error { return f.Chdir() }\n", "os.(*File).Chdir"},
		{"A06", m + "internal/root", "package root\nimport \"os\"\nfunc poc4() ([]byte, error) { return os.ReadFile(\"record.json\") }\n", "os.ReadFile"},
		{"A07", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nfunc poc4() (int, error) { return unix.Openat(unix.AT_FDCWD, \"x\", unix.O_RDONLY, 0) }\n", "unix.AT_FDCWD"},
		{"A07b", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nfunc poc4() (int, error) { return unix.Openat(-100, \"x\", unix.O_RDONLY, 0) }\n", "constant directory descriptor"},
		{"A08", m + "internal/root", "package root\nimport \"os/user\"\nfunc poc4() string { u, _ := user.Current(); return u.HomeDir }\n", "user.Current"},
		{"A09", m + "internal/root", "package root\nimport \"os/exec\"\nfunc poc4() error { return exec.Command(\"sh\").Run() }\n", "exec.Command is allowed only in"},
		{"A10", m + "internal/root", "package root\nimport \"path/filepath\"\nfunc poc4() (string, error) { return filepath.EvalSymlinks(\"x\") }\n", "filepath.EvalSymlinks"},
		{"A11", m + "internal/envx", "package envx\nimport \"os\"\nfunc Get(k string) string { return os.Getenv(k) }\n", "os.Getenv is allowed only in"},
		{"A12", m + "cmd/sch", "package main\nimport \"os\"\nfunc cmdRootApply() { if d := os.Getenv(\"SCH_POC4_DIR\"); d != \"\" { os.Chdir(d) } }\n", "os.Getenv is allowed only in"},
		{"A12b", m + "cmd/sch", "package main\nimport \"os\"\nfunc cmdRootApply(d string) { os.Chdir(d) }\n", "not a constant absolute path"},
		{"A13", m + "internal/root", "package root\nimport \"os\"\nvar poc4 = (*os.File).Chdir\n", "os.(*File).Chdir"},
		{"N11a", m + "internal/root", "package root\nimport \"path/filepath\"\nvar _, _ = filepath.Abs(\".\")\n", "filepath.Abs"},
		{"N11b", m + "internal/root", "package root\nimport \"os/exec\"\nvar _, _ = exec.LookPath(\"sh\")\n", "exec.LookPath"},
		{"N11c", m + "internal/root", "package root\nimport \"os\"\nvar _, _ = os.CreateTemp(\"\", \"x\")\n", "os.CreateTemp"},
		{"N11d", m + "internal/root", "package root\nimport . \"os\"\nvar _ = Getenv(\"X\")\n", "dot-import"},
		{"N11d2", m + "internal/root", "package root\nimport o \"os\"\nvar _ = o.Getenv(\"X\")\n", "os.Getenv is allowed only in"},
		{"relpath", m + "internal/proc", "package proc\nimport \"os\"\nfunc sanitizeFDs() { os.Open(\"dev/fd\") }\n", "not a constant absolute path"},
		{"relconst", m + "internal/proc", "package proc\nimport (\n\t\"context\"\n\t\"os/exec\"\n)\nfunc command(ctx context.Context) { exec.CommandContext(ctx, \"proc/self/fd/3\") }\n", "not a constant absolute path"},
		{"value", m + "internal/proc", "package proc\nimport \"os\"\nfunc sanitizeFDs() { f := os.Open; f(\"/dev/fd\") }\n", "used as a value"},
		{"embed", m + "internal/root", "package root\nimport \"os\"\ntype w struct{ *os.File }\nfunc poc4(x w) error { return x.Chdir() }\n", "os.(*File).Chdir"},
		{"linkname", m + "internal/root", "package root\nimport _ \"unsafe\"\n//go:linkname poc4 os.Getenv\nfunc poc4(string) string\n", "go:linkname"},
		{"import", m + "internal/root", "package root\nimport \"unicode\"\nvar _ = unicode.IsUpper\n", "is not reviewed"},
		{"syscall", m + "internal/trust", "package trust\nimport \"syscall\"\nfunc readLinkFD(n uintptr) { syscall.Syscall(n, 0, 0, 0) }\n", "must be a constant"},
	}
	for _, c := range cases {
		f, err := parser.ParseFile(s.fset, c.id+".go", c.src, parser.ParseComments)
		if err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		hits, _, err := s.check(c.pkg, []*ast.File{f})
		if err != nil && c.id != "linkname" {
			t.Fatalf("%s: %v", c.id, err)
		}
		if !strings.Contains(strings.Join(hits, "\n"), c.want) {
			t.Errorf("CONTROL %s: the checker missed it (want %q): %q", c.id, c.want, hits)
		}
	}
	// Allowed shapes pass: no false refusals hide behind the cases above.
	for _, c := range []struct{ id, pkg, src string }{
		{"ok-open", m + "internal/proc", "package proc\nimport \"os\"\nfunc sanitizeFDs() { os.Open(\"/dev/fd\") }\n"},
		{"ok-varpath", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nfunc Open(dir string) { unix.Open(dir, unix.O_RDONLY, 0) }\n"},
		{"ok-constpath", m + "internal/proc", "package proc\nimport (\n\t\"context\"\n\t\"os/exec\"\n)\nfunc command(ctx context.Context) { exec.CommandContext(ctx, \"/proc/self/fd/3\") }\n"},
		{"ok-at", m + "internal/safefs", "package safefs\nimport \"golang.org/x/sys/unix\"\nfunc f(fd int) { unix.Openat(fd, \"x\", unix.O_RDONLY, 0) }\n"},
	} {
		f, err := parser.ParseFile(s.fset, c.id+".go", c.src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if hits, _, err := s.check(c.pkg, []*ast.File{f}); err != nil || len(hits) != 0 {
			t.Errorf("CONTROL %s: an allowed shape was refused: %q %v", c.id, hits, err)
		}
	}
	// A14, A15: a package lost from the set is noticed.
	drop := func(names ...string) []listedPkg {
		var out []listedPkg
		for _, p := range mod {
			keep := true
			for _, n := range names {
				keep = keep && rel(p.ImportPath) != n
			}
			if keep {
				out = append(out, p)
			}
		}
		return out
	}
	if probs := checkPackageSet(mod); len(probs) != 0 {
		t.Errorf("CONTROL: the real package set has problems: %q", probs)
	}
	for _, lost := range [][]string{{"internal/wrapper"}, {"internal/trust", "internal/wrapper"}, {"cmd/sch"}} {
		probs := strings.Join(checkPackageSet(drop(lost...)), "\n")
		for _, n := range lost {
			if !strings.Contains(probs, n+": missing") {
				t.Errorf("CONTROL: dropping %v went unnoticed: %q", lost, probs)
			}
		}
	}
}
