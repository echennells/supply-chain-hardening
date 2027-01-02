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
	"slices"
	"sort"
	"strings"
	"testing"
)

// R4-2 / R5-1, rules 1.4 and 2.1: root's code may use nothing that reads its
// environment or working directory, resolves a relative path, or starts a
// process, unless a reviewer allowed that one use here. This is default deny,
// not a list of banned names:
//
//   - The packages are the import graph of cmd/sch (go list -mod=readonly -deps
//     -export) for all four release targets (linux/darwin x amd64/arm64,
//     CGO_ENABLED=0): every package compiled into sch, the root half of cmd/sch
//     and any package added later included. No vendor/ directory, no nested or
//     unexpected module (also enforced by go.yml's go list -m all), and no
//     unbuilt non-test Go file (such as cgo) may exist.
//   - Each package is type-checked (go/types, with the export data go list
//     built), so every identifier is resolved to its object whatever the
//     import name, dot-import, method value, method expression or embedding.
//   - Every identifier used from a watched package (watchedPkgs) must have an
//     entry in ambientAllow, with a one-line reason and, where it matters, the
//     exact package/function scope and enforced argument or assignment values.
//     Watched functions cannot be leaked as values (unless explicitly allowed)
//     or through closures; deny-listed method names (Chdir, Run, ...) cannot be
//     invoked through local interfaces or type parameters; blank imports of
//     watched packages and /proc/.../{environ,cwd} paths are refused.
//   - A function whose string parameter names a path, and that takes no
//     directory descriptor before it, resolves that path against the working
//     directory when it is relative: each call must pass an allowed constant
//     absolute path, or sit in a function its entry names. Directory descriptor
//     arguments must come from a trusted handle or openat, never a constant or
//     an unreviewed integer.
//
// The behavioural test (cmd/sch TestRootApplyIgnoresAmbientInput: a hostile
// environment, including every upper-case name in the sources, and a hostile
// working directory change nothing root writes) stays the primary guard; this
// one fails at review time, before a test has to happen to exercise the code.

const modulePath = "github.com/echennells/supply-chain-hardening"

// sysPkg has the system calls of golang.org/x/sys/unix under the same names, so
// that Windows can have its own. A use of one counts as a use of the kernel's.
const sysPkg = modulePath + "/internal/sys"

// releaseTargets are every GOOS/GOARCH pair sch builds for (R5-1 class 6).
var releaseTargets = [][2]string{
	{"linux", "amd64"},
	{"linux", "arm64"},
	{"darwin", "amd64"},
	{"darwin", "arm64"},
}

// rootSideFloor must all be in the graph: a CONTROL against a graph computed
// wrongly or packages silently lost.
var rootSideFloor = []string{
	"cmd/sch",
	"internal/envfile",
	"internal/npmrc",
	"internal/plan",
	"internal/policy",
	"internal/probe",
	"internal/proc",
	"internal/projectscan",
	"internal/render",
	"internal/report",
	"internal/root",
	"internal/safefs",
	"internal/selfcheck",
	"internal/sources",
	"internal/sys",
	"internal/trust",
	"internal/verify",
	"internal/wrapper",
}

// watchedPkgs: every identifier used from one of these needs an ambientAllow
// entry. The value is the key prefix.
var watchedPkgs = map[string]string{
	"os":                    "os",
	"os/exec":               "exec",
	"os/user":               "user",
	"os/signal":             "signal",
	"syscall":               "syscall",
	"golang.org/x/sys/unix": "unix",
	sysPkg:                  "unix", // the same calls (checkPassThrough)
	"path/filepath":         "filepath",
	"io/ioutil":             "ioutil",
	"runtime":               "runtime",
	"runtime/debug":         "debug",
	"time":                  "time",
	"flag":                  "flag",
	"unsafe":                "unsafe",
	"reflect":               "reflect",
	"plugin":                "plugin",
	"net":                   "net",
	"net/http":              "http",
	"mime":                  "mime",
	"crypto/tls":            "tls",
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
	"embed":           "compiler-supplied bytes only, no host filesystem or environment access",
	"encoding/binary": "byte-order decoding",
	"encoding/base64": "base64 over values it is given",
	"iter":            "types of loops over values",
	"encoding/hex":    "hex encoding",
	"encoding/json":   "JSON over values it is given",
	"encoding/xml":    "XML over values it is given",
	"errors":          "error values",
	"fmt":             "formatting to a writer it is given (Scan* reads stdin and is unused)",
	"io":              "interfaces and copying between values it is given",
	"io/fs":           "file mode and error values; it opens nothing by itself",
	"maps":            "map functions (Clone, Equal)",
	"path":            "path functions on text (no Abs)",
	"net/netip":       "address and prefix operations on values, no name resolution",
	"net/url":         "address parsing; it opens nothing",
	"regexp":          "regular expressions",
	"slices":          "slice functions",
	"sort":            "sorting",
	"strconv":         "number formatting",
	"strings":         "string functions",
	"sync":            "locks and once-values",
	"unicode/utf16":   "text of a Windows variable to and from bytes",
	"unicode":         "character classes",
	"unicode/utf8":    "UTF-8 decoding",
}

// denyInterfaceMethods cannot be invoked via an interface or type parameter
// (R5-1 class 2: closes `interface{ Chdir() error }` wrapping `*os.File` etc.).
var denyInterfaceMethods = map[string]bool{
	"Chdir":          true,
	"Getwd":          true,
	"Start":          true,
	"Run":            true,
	"Output":         true,
	"CombinedOutput": true,
}

// allow is one reviewed use.
type allow struct {
	why            string   // one line: why root may use it
	in             []string // where: a package ("internal/proc") or a function ("cmd/sch.sudoRootApply"); none: any
	cwdPath        int      // the 1-based argument resolved against the working directory when relative
	varPathIn      []string // functions where that argument may be a variable; why says why it is absolute there
	notPath        bool     // its path-named string parameter names no file
	constArg       int      // a 1-based argument that must be a compile-time constant
	constVals      []string // if set, the constant string or exact int value for cwdPath/constArg must match one of these
	constIdent     string   // if set, constArg must be this named constant identifier
	valueIn        []string // scopes where a watched function may be used as a value (not immediately called)
	assignConst    string   // for a watched struct field: may only be assigned this exact constant string
	assignVars     []string // for a watched struct field: may only be assigned one of these package-level vars ("pkg.Var")
	assignNonNilIn []string // scopes where assignVars may instead be any non-nil value (user-half childEnv)
}

// Reasons shared by many entries.
const (
	whyErrno  = "an errno value an error is compared with"
	whyFlag   = "a flag or constant for a descriptor-based call"
	whyAt     = "relative to a directory descriptor the trust walk opened (dirfd provenance enforced below)"
	whyFD     = "acts on a descriptor already opened and judged"
	whyFile   = "an *os.File over a descriptor already opened and judged"
	whyString = "string handling only; it resolves nothing"
	whyStat   = "a field of an fstat/fstatfs/getrlimit result"
	whyCmd    = "root runs proc, the user half runs sudo, a tool probe or trusted Git"
	whyMain   = "the process's own arguments and standard streams, handed to run()"
	whyVer    = "the version line: build facts compiled into the binary"
	whyFlags  = "FlagSet parses the explicit argument slice it is given (never os.Args)"
)

// Where the uses that matter may be.
var (
	inProc    = []string{"internal/proc"}
	inCmdProc = []string{"internal/proc", "cmd/sch.sudoRootApply", "cmd/sch.sudoRootRemove"}
	inCmdAny  = []string{"internal/proc", "cmd/sch.sudoRootApply", "cmd/sch.sudoRootRemove", "internal/probe.runProgram"}
	inCmdRun  = []string{"internal/projectscan.clone", "internal/projectscan.gitReader.run", "internal/proc.RunTrusted", "cmd/sch.sudoRootApply", "cmd/sch.sudoRootRemove", "internal/probe.runProgram"}
	inMain    = []string{"cmd/sch.main"}
	inVer     = []string{"cmd/sch.versionLine"}
	inDarwinR = []string{"internal/trust.readLinkFD"}
	inCmd     = []string{"cmd/sch"}
	inUserEnv = []string{"internal/probe.runProgram", "internal/projectscan.clone", "internal/projectscan.gitReader.run"}
)

// ambientAllow is the reviewed list. Keys: <prefix>.<Name> for a package-level
// object, <prefix>.<Type>.<Name> for a field or method (<prefix>.(*T).<Name>
// for a pointer method), <prefix>.<Type>.* for every data field of a struct.
var ambientAllow = map[string]allow{
	// Explicit project checks. None are privileged commands.
	"os.Getuid":                     {why: "reject a change of identity before scanning", in: []string{"internal/projectscan.UserAllowed"}},
	"flag.(*FlagSet).Args":          {why: "the explicit scan argument list and its help", in: []string{"cmd/sch.cmdScan"}},
	"filepath.ToSlash":              {why: "one spelling of a path that the person excludes or accepts; it names nothing to open", in: []string{"cmd/sch.cmdScan", "cmd/sch.unreadFiles.Set"}, notPath: true},
	"flag.(*FlagSet).PrintDefaults": {why: "the explicit scan argument list and its help", in: []string{"cmd/sch.cmdScan"}},
	"os.Interrupt":                  {why: "cancel scans and clean up Git subprocesses and temporary data", in: []string{"cmd/sch.cmdScan"}},
	"signal.NotifyContext":          {why: "cancel scans and clean up Git subprocesses and temporary data", in: []string{"cmd/sch.cmdScan"}},
	"os.(*File).ReadDir":            {why: "list open project directories and identify links", in: []string{"internal/projectscan.scanner.walk"}},
	"os.ModeIrregular":              {why: "identify Windows junctions during non-root checkout review", in: []string{"internal/projectscan.scanner.walk"}},
	"os.ModeSymlink":                {why: "list open project directories and identify links", in: []string{"internal/projectscan.scanner.walk"}},
	"os.(*File).Stat":               {why: "check the open descriptor before reading", in: []string{"internal/projectscan.scanner.gitScan", "internal/projectscan.scanner.read", "internal/projectscan.scanner.notes", "internal/projectscan.scanner.readSource", "internal/projectscan.readCredentials"}},
	"os.ModeCharDevice":             {why: "refuse secrets entered on a terminal", in: []string{"internal/projectscan.readCredentials"}},
	"unix.Poll":                     {why: "wait for caller-supplied credential input with bounded cancellation latency", in: []string{"internal/projectscan.credentialReader.Read"}},
	"unix.PollFd":                   {why: "wait for caller-supplied credential input with bounded cancellation latency", in: []string{"internal/projectscan.credentialReader.Read"}},
	"unix.PollFd.Fd":                {why: "wait for caller-supplied credential input with bounded cancellation latency", in: []string{"internal/projectscan.credentialReader.Read"}},
	"unix.PollFd.Events":            {why: "wait for caller-supplied credential input with bounded cancellation latency", in: []string{"internal/projectscan.credentialReader.Read"}},
	"unix.POLLIN":                   {why: "wait for caller-supplied credential input with bounded cancellation latency", in: []string{"internal/projectscan.credentialReader.Read"}},
	"unix.EINTR":                    {why: "wait for caller-supplied credential input with bounded cancellation latency", in: []string{"internal/projectscan.credentialReader.Read"}},
	"os.(*File).Read":               {why: "wait for caller-supplied credential input with bounded cancellation latency", in: []string{"internal/projectscan.credentialReader.Read"}},
	"filepath.Abs":                  {why: "resolve the user-selected repository in the unprivileged caller's working directory", in: []string{"internal/projectscan.scanner.gitScan", "internal/projectscan.scanner.parents"}, cwdPath: 1, varPathIn: []string{"internal/projectscan.scanner.gitScan", "internal/projectscan.scanner.parents"}},
	"os.Lstat":                      {why: "inspect the absolute .git path below the selected local repository, and the names of project files above it", in: []string{"internal/projectscan.scanner.gitScan", "internal/projectscan.firstOf"}, cwdPath: 1, varPathIn: []string{"internal/projectscan.scanner.gitScan", "internal/projectscan.firstOf"}},
	"os.Stat":                       {why: "recognize the home folder among the folders above a scanned project", in: []string{"internal/projectscan.scanner.parents"}, cwdPath: 1, varPathIn: []string{"internal/projectscan.scanner.parents"}},
	"os.UserHomeDir":                {why: "stop at the home folder of the unprivileged caller", in: []string{"internal/projectscan.scanner.parents"}},
	"filepath.Dir":                  {why: whyString, notPath: true, in: []string{"internal/projectscan.scanner.parents"}},
	"filepath.Join":                 {why: whyString, notPath: true, in: []string{"internal/projectscan.firstOf"}},
	"filepath.EvalSymlinks":         {why: "find the real folders above a scanned project", in: []string{"internal/projectscan.scanner.parents"}, cwdPath: 1, varPathIn: []string{"internal/projectscan.scanner.parents"}},
	"os.MkdirTemp":                  {why: "create a private scratch directory for a bare clone", in: []string{"internal/projectscan.scanner.remote"}, cwdPath: 1, constVals: []string{"/tmp"}},
	"os.RemoveAll":                  {why: "remove only the absolute scratch directory returned by MkdirTemp", in: []string{"internal/projectscan.scanner.cleanupRemote"}, cwdPath: 1, varPathIn: []string{"internal/projectscan.scanner.cleanupRemote"}},
	"syscall.SysProcAttr.Setpgid":   {why: "isolate a Git process for group cancellation", in: []string{"internal/projectscan.clone", "internal/projectscan.gitReader.run"}},
	"exec.Cmd.Cancel":               {why: "isolate a Git process for group cancellation", in: []string{"internal/projectscan.clone", "internal/projectscan.gitReader.run"}},
	"syscall.Kill":                  {why: "cancel only the process group of this Git fetch", in: []string{"internal/projectscan.killFetch"}},
	"exec.Cmd.Process":              {why: "cancel only the process group of this Git fetch", in: []string{"internal/projectscan.killFetch"}},
	"os.Process.Pid":                {why: "cancel only the process group of this Git fetch", in: []string{"internal/projectscan.killFetch"}},

	// The remote scan relays only smart HTTP discovery and upload-pack.
	"net.ParseIP":                            {why: "reject literal IP addresses as remote hosts", in: []string{"internal/projectscan.remoteURL"}},
	"syscall.RawConn":                        {why: "check the selected destination before connecting", in: []string{"internal/projectscan.safeDial"}},
	"net.Listen":                             {why: "private relay for Git on an ephemeral loopback port", in: []string{"internal/projectscan.cloneViaHTTP"}, constArg: 2, constVals: []string{"127.0.0.1:0"}},
	"net.Listener":                           {why: "one loopback-only server per remote scan", in: []string{"internal/projectscan.cloneViaHTTP", "internal/projectscan.serveLoopback"}},
	"http.Server":                            {why: "one loopback-only server per remote scan", in: []string{"internal/projectscan.cloneViaHTTP", "internal/projectscan.serveLoopback"}},
	"net.Listener.Addr":                      {why: "configure and close the bounded loopback relay", in: []string{"internal/projectscan.cloneViaHTTP"}},
	"net.Addr.String":                        {why: "configure and close the bounded loopback relay", in: []string{"internal/projectscan.cloneViaHTTP"}},
	"http.Server.BaseContext":                {why: "configure and close the bounded loopback relay", in: []string{"internal/projectscan.cloneViaHTTP"}},
	"http.Server.Handler":                    {why: "configure and close the bounded loopback relay", in: []string{"internal/projectscan.cloneViaHTTP"}},
	"http.Server.IdleTimeout":                {why: "configure and close the bounded loopback relay", in: []string{"internal/projectscan.cloneViaHTTP"}},
	"http.Server.MaxHeaderBytes":             {why: "configure and close the bounded loopback relay", in: []string{"internal/projectscan.cloneViaHTTP"}},
	"http.Server.ReadHeaderTimeout":          {why: "configure and close the bounded loopback relay", in: []string{"internal/projectscan.cloneViaHTTP"}},
	"http.Server.ReadTimeout":                {why: "configure and close the bounded loopback relay", in: []string{"internal/projectscan.cloneViaHTTP"}},
	"http.(*Server).Close":                   {why: "configure and close the bounded loopback relay", in: []string{"internal/projectscan.cloneViaHTTP"}},
	"http.(*Server).Serve":                   {why: "serve only the listener created by cloneViaHTTP", in: []string{"internal/projectscan.serveLoopback"}},
	"http.RoundTripper":                      {why: "upstream transport for the explicitly selected HTTPS repository", in: []string{"internal/projectscan.(package)", "internal/projectscan.cloneViaHTTP"}},
	"net.Dialer":                             {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"net.Dialer.Control":                     {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"net.Dialer.Timeout":                     {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"tls.Config":                             {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"tls.Config.MinVersion":                  {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"tls.VersionTLS12":                       {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"http.Transport":                         {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"http.Transport.DialContext":             {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"http.Transport.DisableCompression":      {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"http.Transport.MaxResponseHeaderBytes":  {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"http.Transport.ResponseHeaderTimeout":   {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"http.Transport.TLSClientConfig":         {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"http.Transport.TLSHandshakeTimeout":     {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"http.(*Transport).CloseIdleConnections": {why: "direct HTTPS with destination checks, certificate validation and bounded timeouts", in: []string{"internal/projectscan.fetchTips"}},
	"net.(*Dialer).DialContext":              {why: "use only the restricted dialer on the dedicated HTTPS transport", in: []string{"internal/projectscan.fetchTips"}, valueIn: []string{"internal/projectscan.fetchTips"}},
	"http.ResponseWriter":                    {why: "respond to the local Git process", in: []string{"internal/projectscan.gitHTTP.fail", "internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.ResponseWriter.WriteHeader":        {why: "generic failure without server or credential details", in: []string{"internal/projectscan.gitHTTP.fail"}},
	"http.StatusBadGateway":                  {why: "generic failure without server or credential details", in: []string{"internal/projectscan.gitHTTP.fail"}},
	"http.(*Request).SetBasicAuth":           {why: "credentials supplied on stdin, only for this HTTPS request", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}, notPath: true},
	"http.(*Request).Context":                {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Header.Values":                     {why: "reject ambiguous Git content encodings", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"mime.ParseMediaType":                    {why: "parse only a Git response media type with optional parameters", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"os.SameFile":                            {why: "compare the opened Git root with the named one, and a folder with the home folder", in: []string{"internal/projectscan.scanner.gitScan", "internal/projectscan.scanner.parents"}},
	"http.Header.Get":                        {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Header.Set":                        {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.MaxBytesReader":                    {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.NewRequestWithContext":             {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.NotFound":                          {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Request":                           {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Request.Body":                      {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Request.Header":                    {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Request.Method":                    {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Request.RequestURI":                {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Request.URL":                       {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Response.Body":                     {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Response.ContentLength":            {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Response.Header":                   {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.Response.StatusCode":               {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.ResponseWriter.Header":             {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.RoundTripper.RoundTrip":            {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},
	"http.StatusOK":                          {why: "relay only the two Git read operations to the selected host without redirects", in: []string{"internal/projectscan.gitHTTP.ServeHTTP"}},

	// The process itself.
	"os.Geteuid":      {why: "the process's own effective uid"},
	"os.Getegid":      {why: "the process's own effective gid", in: []string{"internal/sys", "internal/trust.readOwnGroups", "internal/projectscan.UserAllowed"}},
	"unix.Geteuid":    {why: "the process's own effective uid"},
	"unix.Getegid":    {why: "the process's own effective gid"},
	"unix.FromNative": {why: whyString},
	"unix.Native":     {why: whyString},
	"unix.JSONText":   {why: whyString},
	"os.Getgid":       {why: "the process's own real gid (decision 17: none of its groups reads as the overflow id)", in: []string{"internal/trust.readOwnGroups", "internal/projectscan.UserAllowed"}},
	"unix.Getgroups": {why: "the process's own supplementary groups: may the user half keep the group of an npmrc it merges (S3C2-1); decision 17: none of them reads as the overflow id",
		in: []string{"internal/plan.canKeepGroup", "internal/trust.readOwnGroups"}},
	"os.Getpid": {why: "a number in a 0600 copy's name", in: []string{"internal/safefs.CopyBeside"}},
	"os.Args":   {why: whyMain, in: inMain},
	"os.Exit":   {why: whyMain, in: inMain},
	"os.Stdin":  {why: whyMain, in: inMain},
	"os.Stdout": {why: whyMain, in: inMain},
	"os.Stderr": {why: whyMain, in: inMain},
	"os.Getenv": {why: "SUDO_UID, DOAS_USER, PKEXEC_UID only pick sch apply/remove refusal under sudo (decision 1); GODEBUG, GOTRACEBACK only make a root run refuse (PL2-3); COMPOSER_HOME, CARGO_HOME, XDG_CONFIG_HOME are only named, in a note or a GAP row for root (root.Moved); nothing is taken from them", in: []string{"cmd/sch.cmdApply", "cmd/sch.cmdRemove", "cmd/sch.rootShell", "cmd/sch.runtimeEnvRefusal"}, constArg: 1, constVals: []string{"SUDO_UID", "DOAS_USER", "PKEXEC_UID", "GODEBUG", "GOTRACEBACK", "COMPOSER_HOME", "CARGO_HOME", "XDG_CONFIG_HOME"}},
	"os.LookupEnv": {why: "HOME, in the caller's own half only (decision 16): where its files go; the caller's trust policy judges that directory before anything is written, and root-apply never comes here",
		in: []string{"cmd/sch.callerHome"}, constArg: 1, constVals: []string{"HOME"}},
	"os.Environ":  {why: "reads the invoking non-root user's environment for user-half tool probing (guarded by os.Geteuid() == 0; never reachable from root)", in: []string{"internal/probe.readUserEnv"}},
	"os.Getwd":    {why: "finds the non-root user's working directory for project exclusion and repository checks, guarded by effective UID", in: []string{"internal/probe.UserWorkDir"}},
	"os.Hostname": {why: "labels sch verify's scope banner for non-root callers (guarded by os.Geteuid() == 0; never reachable from root-apply)", in: []string{"cmd/sch.cmdVerify"}},
	"os.Chdir":    {why: `root changes to "/" first (I-b); enforced constant "/"`, in: []string{"cmd/sch.both", "cmd/sch.cmdRootApply", "cmd/sch.cmdRemove", "cmd/sch.cmdRootRemove"}, cwdPath: 1, constVals: []string{"/"}},
	"os.Executable": {why: "the kernel's record of the running binary (Linux /proc/self/exe; macOS the exec path); the trust walk then judges that path for root, and on Linux it must be the running inode",
		in: []string{"internal/root.SelfExe", "cmd/sch.(package)"}, valueIn: []string{"cmd/sch.(package)"}},
	"os.Open": {why: `/proc/self/fd and /dev/fd listings (enforced constant paths); the user half's --plan, opened as the user (both() refuses --plan as root)`,
		in: []string{"internal/proc.markListed", "internal/proc.sanitizeFDs", "cmd/sch.userHalf"}, cwdPath: 1, constVals: []string{"/proc/self/fd", "/dev/fd"}, varPathIn: []string{"cmd/sch.userHalf"}},
	"os.NewFile":              {why: "wraps a descriptor already opened and judged; its name is a label", notPath: true},
	"os.File":                 {why: whyFile},
	"os.(*File).Close":        {why: whyFile},
	"os.(*File).Fd":           {why: whyFile},
	"os.(*File).ReadAt":       {why: whyFile},
	"os.(*File).Readdirnames": {why: whyFile},
	"os.(*File).Sync":         {why: whyFile},
	"os.(*File).Truncate":     {why: whyFile},
	"os.(*File).Write":        {why: whyFile},
	"os.(*File).WriteAt":      {why: whyFile},

	// CLI flag parsing: FlagSet only (flag.Parse / flag.Args are refused).
	"flag.NewFlagSet":           {why: whyFlags, in: inCmd, notPath: true},
	"flag.ContinueOnError":      {why: whyFlags, in: inCmd},
	"flag.(*FlagSet).SetOutput": {why: whyFlags, in: inCmd},
	"flag.(*FlagSet).Bool":      {why: whyFlags, in: inCmd, notPath: true},
	"flag.(*FlagSet).BoolVar":   {why: whyFlags, in: inCmd, notPath: true},
	"flag.(*FlagSet).IntVar":    {why: whyFlags, in: inCmd, notPath: true},
	"flag.(*FlagSet).StringVar": {why: whyFlags, in: inCmd, notPath: true},
	"flag.(*FlagSet).Var":       {why: whyFlags, in: inCmd, notPath: true},
	"flag.Flag":                 {why: whyFlags, in: inCmd},
	"flag.Flag.Name":            {why: whyFlags, in: inCmd},
	"flag.(*FlagSet).Parse":     {why: whyFlags, in: inCmd},
	"flag.(*FlagSet).Visit":     {why: whyFlags, in: inCmd},
	"flag.(*FlagSet).NArg":      {why: whyFlags, in: inCmd},

	// Child processes: proc (root), sudoRootApply (user -> sudo), and probe.runTool (non-root user tool probes).
	"exec.Command": {why: "sudo, run by the user half at the absolute host path ResolveExec returned (no PATH search)",
		in: []string{"cmd/sch.sudoRootApply", "cmd/sch.sudoRootRemove"}, cwdPath: 1, varPathIn: []string{"cmd/sch.sudoRootApply", "cmd/sch.sudoRootRemove"}},
	"exec.CommandContext": {why: "proc's child (Linux /proc/self/fd/3, macOS judged host path) or the user half's trust-walked tool or /usr/bin/git",
		in: []string{"internal/proc.command", "internal/probe.runProgram", "internal/projectscan.clone", "internal/projectscan.gitReader.run"}, cwdPath: 2, constVals: []string{"/proc/self/fd/3"}, varPathIn: []string{"internal/proc.command", "internal/probe.runProgram", "internal/projectscan.clone", "internal/projectscan.gitReader.run"}},
	"exec.Cmd":                      {why: whyCmd, in: append(inCmdAny, "internal/projectscan.killFetch")},
	"exec.(*Cmd).Run":               {why: whyCmd + " (Dir and Env assignments enforced in the same function)", in: inCmdRun},
	"exec.Cmd.Args":                 {why: whyCmd, in: inCmdProc},
	"exec.Cmd.Dir":                  {why: whyCmd + `; enforced constant "/"`, in: inCmdRun, assignConst: "/"},
	"exec.Cmd.Env":                  {why: whyCmd + "; enforced fixed package-level Env/sudoEnv (or a non-nil explicit probe or Git environment in the user half)", in: inCmdRun, assignVars: []string{"internal/proc.Env", "cmd/sch.sudoEnv"}, assignNonNilIn: inUserEnv},
	"exec.Cmd.ExtraFiles":           {why: "passes the judged descriptor as the child's fd 3", in: []string{"internal/proc.command"}},
	"exec.Cmd.Stdin":                {why: whyCmd, in: append(inCmdProc, "internal/projectscan.gitReader.run")},
	"exec.Cmd.Stdout":               {why: whyCmd, in: append(inCmdAny, "internal/projectscan.gitReader.run")},
	"exec.Cmd.Stderr":               {why: whyCmd, in: append(inCmdAny, "internal/projectscan.gitReader.run")},
	"exec.Cmd.SysProcAttr":          {why: "a new session and parent-death signal for proc, or a separate process group for a user-half Git process", in: []string{"internal/proc.command", "internal/projectscan.clone", "internal/projectscan.gitReader.run"}},
	"exec.Cmd.WaitDelay":            {why: "bounds how long a killed or exited child's pipes are waited for (S3C2-5 for probe.runProgram)", in: append([]string{"internal/probe.runProgram", "internal/projectscan.clone", "internal/projectscan.gitReader.run"}, inProc...)},
	"exec.ErrWaitDelay":             {why: "the error WaitDelay gives", in: append([]string{"internal/probe.runTool", "internal/probe.runProgram"}, inProc...)},
	"syscall.SysProcAttr":           {why: "a new session and parent-death signal for proc, or a separate process group for a user-half Git process", in: []string{"internal/proc.command", "internal/projectscan.clone", "internal/projectscan.gitReader.run"}},
	"unix.(*Timespec).Nano":         {why: "a time that fstatat gave, as a number; a wrapper compares Cargo.toml with Cargo.lock", in: []string{"internal/trust.Resolver.lookFrom"}},
	"syscall.Exec":                  {why: "replace a non-root PATH wrapper with the trusted, absolute tool or sfw in the invoking session; replace refuses uid 0", in: []string{"internal/wrapper.replace"}, cwdPath: 1, varPathIn: []string{"internal/wrapper.replace"}},
	"syscall.SysProcAttr.Setsid":    {why: "the child gets no controlling terminal", in: []string{"internal/proc.command"}},
	"syscall.SysProcAttr.Pdeathsig": {why: "the child never outlives root-apply", in: []string{"internal/proc.command"}},
	"syscall.SIGKILL":               {why: "the parent-death signal or cancellation of the user's own Git fetch group", in: []string{"internal/proc.command", "internal/projectscan.killFetch"}},
	"runtime.LockOSThread":          {why: "keeps Pdeathsig tied to the thread that started the child", in: inProc},
	"runtime.UnlockOSThread":        {why: "pairs with LockOSThread", in: inProc},

	// Signals stop a run that may write between steps (I5, CLN1-1, POL1-2,
	// POL1-3), or root ignores them (POL1-1): a signal never ends a run
	// between a write and its record (cmd/sch/signals.go).
	"signal.Notify":   {why: "catches the stop signals, for the whole run (I5, CLN1-1, POL1-2, POL1-3)", in: []string{"cmd/sch.startStops"}},
	"signal.Ignored":  {why: "a stop signal the process was started with ignored (nohup) stays ignored", in: []string{"cmd/sch.startStops"}},
	"os.Signal":       {why: "the type of a caught signal", in: []string{"cmd/sch.(package)", "cmd/sch.startStops"}},
	"syscall.Signal":  {why: "the signal sigDefault puts back to SIG_DFL (PL2-2)", in: []string{"cmd/sch.sigDefault"}},
	"syscall.SIGINT":  {why: "stops the run between steps", in: []string{"cmd/sch.(package)", "cmd/sch.startStops"}},
	"syscall.SIGTERM": {why: "stops the run between steps", in: []string{"cmd/sch.(package)", "cmd/sch.startStops", "cmd/sch.cmdScan"}},
	"syscall.SIGHUP":  {why: "stops the run between steps", in: []string{"cmd/sch.(package)", "cmd/sch.startStops"}},
	"syscall.SIGQUIT": {why: "stops the run between steps (CLN1-1: Go's default ended it with a goroutine dump)", in: []string{"cmd/sch.(package)", "cmd/sch.startStops"}},
	"syscall.SIGTSTP": {why: "ignored by root: it is not stopped part way (CLN1-1)", in: []string{"cmd/sch.(package)"}},
	"syscall.SIGTTIN": {why: "ignored by root: not stopped part way, and a background read fails at once (POL1-1)", in: []string{"cmd/sch.(package)"}},
	"syscall.SIGTTOU": {why: "ignored by root: not stopped part way, and a background write with TOSTOP goes ahead instead of looping (POL1-1); back to SIG_DFL once the command has returned, before root writes its report (PL2-2)", in: []string{"cmd/sch.(package)", "cmd/sch.ttouToDefault"}},
	"syscall.SIGPIPE": {why: "ignored by root: a write to a closed output fails, it does not end root (CLN1-1)", in: []string{"cmd/sch.(package)"}},
	"signal.Ignore":   {why: "P2D1-1: a write past a file size limit fails, it does not kill; POL1-1: root ignores the terminal's stop signals and SIGPIPE", in: []string{"internal/proc.ResetLimits", "cmd/sch.startStops"}},
	"syscall.SIGXFSZ": {why: "the file size limit's signal, ignored", in: []string{"internal/proc.ResetLimits"}},

	// The account database (a static build reads /etc/passwd). $HOME is read
	// once, by cmd/sch.callerHome (os.LookupEnv above).
	"user.LookupId":     {why: "a uid's passwd home from the account database; user.Current would fall back to $HOME and is not allowed", in: []string{"cmd/sch.systemHome"}},
	"user.User.HomeDir": {why: "that passwd home", in: []string{"cmd/sch.systemHome"}},
	"user.UnknownUserIdError": {why: "telling a uid with no entry in the account database from a lookup that failed (rule 1.8: the note says which)",
		in: []string{"cmd/sch.accountHome"}},

	// Build facts.
	"runtime.GOOS":             {why: whyVer + " and fixed platform paths for the user planner and packaged Composer on Linux", in: []string{"cmd/sch.versionLine", "cmd/sch.pnpmConfigDir", "cmd/sch.goEnvPath", "internal/probe.PythonConfigDirs", "internal/probe.PipDataDir", "internal/composer.System", "internal/root.platformRules"}},
	"runtime.GOARCH":           {why: whyVer, in: inVer},
	"runtime.Version":          {why: whyVer, in: inVer},
	"debug.ReadBuildInfo":      {why: whyVer, in: inVer},
	"debug.BuildInfo.Settings": {why: whyVer, in: inVer},
	"debug.BuildSetting.Key":   {why: whyVer, in: inVer},
	"debug.BuildSetting.Value": {why: whyVer, in: inVer},

	// Time (UTC only: never reads $TZ or opens a zone file, I5-a).
	"time.RFC3339Nano": {why: "UTC timestamp format preserving the order of rapid user applies", in: []string{"cmd/sch.saveUserRecord"}},

	"time.Second":         {why: "a duration constant"},
	"time.Minute":         {why: "a duration constant"},
	"time.Millisecond":    {why: "a duration constant"},
	"time.After":          {why: "gives up a project scan that does not end", in: []string{"internal/projectscan.within"}},
	"time.Hour":           {why: "a duration constant"},
	"time.Duration":       {why: "pure duration arithmetic"},
	"time.RFC3339":        {why: "UTC timestamp format constant"},
	"time.Parse":          {why: "parses explicit RFC3339/YYYY-MM-DD timestamps from records and configs without reading $TZ", in: []string{"internal/root.validAppliedAt", "internal/verify.formatAppliedDay", "internal/verify.parseCutoffTime"}},
	"time.Time":           {why: "a UTC instant value; zone-reading methods remain unreviewed/refused"},
	"time.Time.UnixMilli": {why: "pure UTC milliseconds to bound npm-generated cutoffs by the two user queries", in: []string{"internal/verify.npmUserWait"}},
	"time.Time.Unix":      {why: "UTC seconds for rolling cutoffs and pip calendar bounds without reading $TZ", in: []string{"internal/policy", "internal/verify.parsePipDurationDays"}},
	"time.Time.Sub":       {why: "pure monotonic/UTC elapsed duration for cutoff staleness checks in sch verify", in: []string{"internal/verify.runCtx.gradeCutoffRow", "internal/verify.cutoffCoversWindow", "internal/verify.runCtx.countedAtLogin"}},
	"time.Time.After":     {why: "compares two parsed record instants without reading the clock or zone", in: []string{"internal/verify.appliedLater"}},
	"time.Time.IsZero":    {why: "pure zero-value check on UTC instants", in: []string{"internal/root.renderAll", "internal/root.intentFromOptions", "internal/verify.reportTimestamp", "internal/verify.runCtx.gradeCutoffRow", "internal/verify.cutoffCoversWindow"}},
	"time.Now":            {why: "the wall clock (converted via .UTC() immediately)", in: []string{"internal/safefs.CopyBeside", "internal/root.Gather", "internal/root.renderAll", "cmd/sch.defaultNowUTC", "internal/verify.runCtx.checkNpm"}},
	"time.Time.UTC":       {why: "converts to UTC so Format/cutoffs never read $TZ or open a tzdata file (I5-a)", in: []string{"internal/safefs.CopyBeside", "internal/root.Gather", "internal/root.renderAll", "internal/root.intentFromOptions", "cmd/sch.defaultNowUTC", "internal/verify.runCtx.checkNpm", "cmd/sch.saveUserRecord", "internal/probe.Result.Facts", "internal/verify.reportTimestamp", "internal/verify.formatAppliedDay", "internal/verify.runCtx.gradeCutoffRow"}},
	"time.Time.Format":    {why: "renders UTC timestamps (receiver enforced to .UTC())", in: []string{"internal/safefs.CopyBeside", "internal/root.intentFromOptions", "cmd/sch.saveUserRecord", "internal/verify.reportTimestamp", "internal/verify.formatAppliedDay", "internal/verify.runCtx.gradeCutoffRow"}},
	"flag.ErrHelp":        {why: "distinguishes --help (exit 0) from bad flags (exit 2) in sch verify/remove", in: []string{"cmd/sch.cmdVerify", "cmd/sch.cmdRemove", "cmd/sch.cmdRootRemove", "cmd/sch.cmdScan"}},

	// Path strings.
	"filepath.Base": {why: whyString, notPath: true, in: inProc},
	"filepath.Glob": {why: "locates user-side node-manager npm directories in the non-root user half; every match is opened through internal/trust", in: []string{"internal/probe.hostGlob"}},

	// Raw syscalls (macOS freadlink).
	"syscall.Syscall": {why: "freadlink(2), syscall 551, on the link's own descriptor (macOS 13+); enforced constant sysFreadlink (551)",
		in: inDarwinR, constArg: 1, constVals: []string{"551"}, constIdent: "sysFreadlink"},
	"unsafe.Pointer": {why: "the buffers freadlink(2) and fgetattrlist(2) fill; the all-zero struct sigaction sigDefault hands the kernel (PL2-2)", in: []string{"internal/trust.readLinkFD", "internal/trust.aclOf", "cmd/sch.sigDefault"}},
	// PL2-2, PL2-8: SIGTTOU back to SIG_DFL, which os/signal cannot do once
	// signal.Ignore ran: rt_sigaction(2) (Linux: 13 on amd64, 134 on arm64)
	// and sigaction(2) (macOS: 46), with an all-zero action.
	"unix.RawSyscall6":      {why: "rt_sigaction(2), SIG_DFL for one signal (Linux)", in: []string{"cmd/sch.sigDefault"}, constArg: 1, constVals: []string{"13", "134"}},
	"unix.SYS_RT_SIGACTION": {why: "the number of rt_sigaction(2)", in: []string{"cmd/sch.sigDefault"}},
	"syscall.RawSyscall":    {why: "sigaction(2), SIG_DFL for one signal (macOS)", in: []string{"cmd/sch.sigDefault"}, constArg: 1, constVals: []string{"46"}},
	"syscall.SYS_SIGACTION": {why: "the number of sigaction(2)", in: []string{"cmd/sch.sigDefault"}},
	// 2d-macos-acl: a file's ACL for any caller (the xattr answers EPERM to all but root).
	"syscall.Syscall6": {why: "fgetattrlist(2), syscall 228, ATTR_CMN_EXTENDED_SECURITY of a descriptor already opened and judged (macOS); enforced constant sysFgetattrlist (228)",
		in: []string{"internal/trust.aclOf"}, constArg: 1, constVals: []string{"228"}, constIdent: "sysFgetattrlist"},
	"unix.Attrlist":           {why: "the attribute request fgetattrlist(2) is given", in: []string{"internal/trust.aclOf"}},
	"unix.Attrlist.*":         {why: "the attribute request fgetattrlist(2) is given", in: []string{"internal/trust.aclOf"}},
	"unix.ATTR_BIT_MAP_COUNT": {why: whyFlag}, "unix.ATTR_CMN_RETURNED_ATTRS": {why: whyFlag},
	"unix.ATTR_CMN_EXTENDED_SECURITY": {why: whyFlag}, "unix.FSOPT_PACK_INVAL_ATTRS": {why: whyFlag},
	"syscall.ENOEXEC": {why: whyErrno, in: []string{"internal/probe.runTool"}},
	"syscall.ENOSYS":  {why: whyErrno},
	"unix.Sysctl":     {why: "kern.osrelease, to know whether freadlink exists; a sysctl name, not a path", in: []string{"internal/trust.probeFreadlink"}, notPath: true, constArg: 1, constVals: []string{"kern.osrelease"}},
	// The name of the kernel says WSL 1; uname(2) asks for nothing else.
	"unix.Uname":             {why: "the release of the running kernel, to know WSL 1", in: []string{"internal/safefs.OnWSL1"}},
	"unix.Utsname":           {why: "what uname(2) fills", in: []string{"internal/safefs.OnWSL1"}},
	"unix.Utsname.Release":   {why: "what uname(2) fills", in: []string{"internal/safefs.OnWSL1"}},
	"unix.ByteSliceToString": {why: whyString, in: []string{"internal/safefs.OnWSL1"}},

	// Paths resolved against the working directory: constant absolute only.
	"unix.Open": {why: "user-half openRoot opens only the selected scan directory, read-only and no-follow. For root, the resolver's root; trust.Open refuses a relative one (System passes \"/\"). Decision 17: this process's own gid map and the kernel's overflow gid (enforced constant paths; the descriptor must be on procfs)",
		in:      []string{"internal/trust.Open", "internal/trust.readGIDMapStatus", "internal/trust.readOverflowGID", "internal/projectscan.openRoot"},
		cwdPath: 1, constVals: []string{"/proc/self/gid_map", "/proc/sys/kernel/overflowgid"}, varPathIn: []string{"internal/trust.Open", "internal/projectscan.openRoot"}},
	"unix.Stat": {why: "/proc/self/exe, the running inode", in: []string{"internal/root.runningExe"}, cwdPath: 1, constVals: []string{"/proc/self/exe"}},

	// Descriptor-relative calls.
	"unix.Openat":  {why: whyAt},
	"unix.Fstatat": {why: whyAt},
	// The mount ID check can only veto a copy in a previously opened
	// destination directory. Keep the no-follow flag and trusted dirfd.
	"unix.Statx":          {why: whyAt, in: []string{"internal/root.checkIndependentCopy"}, constArg: 3, constVals: []string{"256"}},
	"unix.STATX_MNT_ID":   {why: whyFlag, in: []string{"internal/root.checkIndependentCopy"}},
	"unix.Statx_t":        {why: whyStat, in: []string{"internal/root.checkIndependentCopy"}},
	"unix.Statx_t.Mask":   {why: whyStat, in: []string{"internal/root.checkIndependentCopy"}},
	"unix.Statx_t.Mnt_id": {why: whyStat, in: []string{"internal/root.checkIndependentCopy"}},
	"unix.Readlinkat":     {why: whyAt},
	"unix.Unlinkat":       {why: whyAt},
	"unix.Mkdirat":        {why: whyAt},
	"unix.Renameat":       {why: whyAt},
	"unix.Renameat2":      {why: whyAt},
	"unix.RenameatxNp":    {why: whyAt},
	"unix.Linkat":         {why: whyAt},
	"unix.Faccessat":      {why: whyAt},
	"unix.Fchownat": {why: "decision 17: asks the kernel whether the group, and as the control the owner, a directory already has can be set on it, on the trust walk's descriptor with an empty name (AT_EMPTY_PATH); owner and group stay as they are",
		in: []string{"internal/trust.fchownSameGroup", "internal/trust.fchownSameOwner"}},

	// Descriptor calls.
	"unix.Close":      {why: whyFD},
	"unix.Fstat":      {why: whyFD},
	"unix.Fstatfs":    {why: whyFD},
	"unix.Fsync":      {why: whyFD},
	"unix.Fchmod":     {why: whyFD + " (a file this process created, or one the hard-link rule allows)"},
	"unix.Fchown":     {why: whyFD + " (a file this process created, or one the hard-link rule allows)"},
	"unix.Flock":      {why: whyFD + " (root's lock file)"},
	"unix.FcntlInt":   {why: whyFD + " (close-on-exec, dup)"},
	"unix.Fgetxattr":  {why: whyFD + " (its ACL: macOS, and Linux's system.posix_acl_access and, for decision 17's directory, system.posix_acl_default)"},
	"unix.CloseRange": {why: "marks inherited descriptors close-on-exec", in: inProc},
	"unix.Getrlimit":  {why: "the open-file limit, to mark descriptors close-on-exec; P2D2-1: each limit ResetLimits raises, on macOS only (on Linux it is the getrlimit syscall, not in root's syscall set)", in: []string{"internal/proc.markUpToLimit", "internal/proc.getLimit"}},
	"unix.Prlimit":    {why: "P2D2-1: root reads its own limits as prlimit64 on itself (Linux), the call Setrlimit makes", in: []string{"internal/proc.getLimit"}},
	"unix.Setrlimit":  {why: "P2D1-1, P2D2-1: root's own limits, before it writes anything (core 0, the rest raised or refused)", in: []string{"internal/proc.ResetLimits", "internal/proc.need.raise"}},
	"unix.Rlimit":     {why: whyStat, in: inProc},
	"unix.Stat_t":     {why: whyStat},
	"unix.Statfs_t":   {why: whyStat},
	"unix.Stat_t.*":   {why: whyStat},
	"unix.Statfs_t.*": {why: whyStat},
	"unix.Rlimit.*":   {why: whyStat},

	"unix.Timespec.Sec":  {why: whyStat + " (cache invalidation on ctime change; decision 21)", in: []string{"internal/trust.statCtime"}},
	"unix.Timespec.Nsec": {why: whyStat + " (cache invalidation on ctime change; decision 21)", in: []string{"internal/trust.statCtime"}},

	// Flags and constants.
	"unix.O_RDONLY": {why: whyFlag}, "unix.O_WRONLY": {why: whyFlag}, "unix.O_RDWR": {why: whyFlag},
	"unix.O_CREAT": {why: whyFlag}, "unix.O_EXCL": {why: whyFlag}, "unix.O_NOFOLLOW": {why: whyFlag},
	"unix.O_NONBLOCK": {why: whyFlag}, "unix.O_NOCTTY": {why: whyFlag}, "unix.O_CLOEXEC": {why: whyFlag},
	"unix.O_DIRECTORY": {why: whyFlag}, "unix.O_PATH": {why: whyFlag}, "unix.O_SYMLINK": {why: whyFlag},
	"unix.AT_SYMLINK_NOFOLLOW": {why: whyFlag}, "unix.AT_REMOVEDIR": {why: whyFlag}, "unix.AT_EACCESS": {why: whyFlag},
	"unix.AT_EMPTY_PATH": {why: whyFlag}, "unix.PROC_SUPER_MAGIC": {why: whyFlag},
	"unix.W_OK": {why: whyFlag}, "unix.X_OK": {why: whyFlag},
	"unix.RENAME_NOREPLACE": {why: whyFlag}, "unix.RENAME_EXCL": {why: whyFlag},
	"unix.LOCK_EX": {why: whyFlag}, "unix.LOCK_NB": {why: whyFlag}, "unix.LOCK_SH": {why: whyFlag},
	"unix.F_SETFD": {why: whyFlag}, "unix.FD_CLOEXEC": {why: whyFlag}, "unix.F_DUPFD_CLOEXEC": {why: whyFlag},
	"unix.CLOSE_RANGE_CLOEXEC": {why: whyFlag}, "unix.RLIMIT_NOFILE": {why: whyFlag},
	"unix.RLIMIT_CORE": {why: whyFlag}, "unix.RLIMIT_FSIZE": {why: whyFlag}, "unix.RLIMIT_CPU": {why: whyFlag},
	"unix.RLIMIT_AS": {why: whyFlag}, "unix.RLIMIT_DATA": {why: whyFlag}, "unix.RLIMIT_NPROC": {why: whyFlag}, "unix.RLIM_INFINITY": {why: whyFlag},
	"unix.RLIMIT_RTTIME": {why: whyFlag}, "unix.RLIMIT_STACK": {why: whyFlag},
	"unix.S_IFMT": {why: whyFlag}, "unix.S_IFCHR": {why: whyFlag}, "unix.S_IFDIR": {why: whyFlag}, "unix.S_IFREG": {why: whyFlag}, "unix.S_IFLNK": {why: whyFlag},
	"unix.ST_NOSUID": {why: whyFlag}, "unix.MNT_NOSUID": {why: whyFlag},

	// Errnos.
	"unix.EACCES": {why: whyErrno}, "unix.EBADF": {why: whyErrno}, "unix.EBUSY": {why: whyErrno},
	"unix.EEXIST": {why: whyErrno}, "unix.EINVAL": {why: whyErrno}, "unix.EISDIR": {why: whyErrno},
	"unix.ELOOP": {why: whyErrno}, "unix.ENODATA": {why: whyErrno}, "unix.ENOENT": {why: whyErrno},
	"unix.ENOSYS": {why: whyErrno}, "unix.ENOTDIR": {why: whyErrno}, "unix.ENOTEMPTY": {why: whyErrno}, "unix.ENOTSUP": {why: whyErrno}, "unix.ENXIO": {why: whyErrno},
	"unix.EOPNOTSUPP": {why: whyErrno}, "unix.EPERM": {why: whyErrno}, "unix.EWOULDBLOCK": {why: whyErrno},
}

// pathParam and fdParam classify parameters by name: x/sys and os name them
// consistently (path, name, oldpath, dir, link; dirfd, fd, olddirfd, pathfd).
var (
	pathParam     = regexp.MustCompile(`(?i)(path|name|dir|file|target|link|^from$|^to$)`)
	fdParam       = regexp.MustCompile(`(?i)fd$`)
	procEnvCwdPat = regexp.MustCompile(`(?i)^/proc/([^/]+/)*(self|thread-self|[0-9]+)/(environ|cwd)(/|$)`)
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
		switch ix := t.(type) {
		case *ast.IndexExpr:
			t = ix.X
		case *ast.IndexListExpr:
			t = ix.X
		}
		if id, ok := t.(*ast.Ident); ok {
			return id.Name + "." + fd.Name.Name
		}
		// Never strip a method receiver on fallback (R6-1): otherwise a method
		// could masquerade as a package-level function with a narrow grant.
		return "?." + fd.Name.Name
	}
	if fd.Recv != nil {
		return "?." + fd.Name.Name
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

// inScope matches (pkgRel, decl) component-wise (R5-1 class 4): a package named
// "cmd/sch.cmdApply" can never inherit "cmd/sch.cmdApply"'s function grant.
func inScope(list []string, pkgRel, decl string) bool {
	for _, w := range list {
		if i := strings.IndexByte(w, '.'); i < 0 {
			if pkgRel == w {
				return true
			}
		} else {
			wPkg, wDecl := w[:i], w[i+1:]
			if pkgRel == wPkg && (decl == wDecl || strings.HasPrefix(decl, wDecl+".")) {
				return true
			}
		}
	}
	return false
}

func allowedIn(a allow, pkgRel, decl string) bool {
	if len(a.in) == 0 {
		return true
	}
	return inScope(a.in, pkgRel, decl)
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
	if e == nil {
		return nil
	}
	if tv, ok := info.Types[e]; ok {
		return tv.Value
	}
	return nil
}

// isTrustType reports whether t is one of the named types in internal/trust.
func isTrustType(t types.Type, names ...string) bool {
	if t == nil {
		return false
	}
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	return ok && n.Obj().Pkg() != nil &&
		n.Obj().Pkg().Path() == modulePath+"/internal/trust" &&
		slices.Contains(names, n.Obj().Name())
}

// isOSFileFdConv reports whether e is int(f.Fd()) for an *os.File (which in
// root code only wraps descriptors opened via unix.Openat or /proc/self/fd).
func isOSFileFdConv(info *types.Info, e ast.Expr) bool {
	c, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok || len(c.Args) != 1 {
		return false
	}
	inner, ok := ast.Unparen(c.Args[0]).(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := ast.Unparen(inner.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Fd" {
		return false
	}
	tv, ok := info.Types[sel.X]
	if !ok {
		return false
	}
	t := tv.Type
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "os" && n.Obj().Name() == "File"
}

// isTrustedDirFDExpr reports whether e is a direct trusted directory descriptor:
// a (*trust.Handle).Fd() call, an internal/trust Handle/frame/Resolver .fd field,
// a unix.Open/unix.Openat/unix.FcntlInt(dup) call, or a parameter/local proven
// to hold one (R5-1 class 3).
func (s *scanner) isTrustedDirFDExpr(info *types.Info, e ast.Expr, trustedObjs map[types.Object]bool) bool {
	if e == nil {
		return false
	}
	e = ast.Unparen(e)
	switch x := e.(type) {
	case *ast.Ident:
		obj := info.Uses[x]
		return obj != nil && trustedObjs[obj]
	case *ast.SelectorExpr:
		if x.Sel.Name == "fd" {
			if tv, ok := info.Types[x.X]; ok && isTrustType(tv.Type, "Handle", "frame", "Resolver") {
				return true
			}
		}
	case *ast.CallExpr:
		if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "Fd" {
				if tv, ok := info.Types[sel.X]; ok && isTrustType(tv.Type, "Handle") {
					return true
				}
			}
			k := s.key(info.Uses[sel.Sel])
			if k == "unix.Open" || k == "unix.Openat" {
				return true
			}
			if k == "unix.FcntlInt" && len(x.Args) >= 1 {
				if conv, ok := ast.Unparen(x.Args[0]).(*ast.CallExpr); ok && len(conv.Args) == 1 {
					return s.isTrustedDirFDExpr(info, conv.Args[0], trustedObjs)
				}
			}
		}
	}
	return false
}

// collectTrustedFDs finds *fd parameters and locals in decl whose values come
// ONLY from trusted descriptor sources (R5-1 class 3: refuses `d := -100`,
// `here()`, and non-fd parameters).
func (s *scanner) collectTrustedFDs(info *types.Info, d ast.Decl) map[types.Object]bool {
	trusted := map[types.Object]bool{}
	tainted := map[types.Object]bool{}
	fd, ok := d.(*ast.FuncDecl)
	if !ok || fd.Body == nil {
		return trusted
	}
	if fd.Type.Params != nil {
		for _, field := range fd.Type.Params.List {
			for _, name := range field.Names {
				if !fdParam.MatchString(name.Name) {
					continue
				}
				if obj := info.Defs[name]; obj != nil {
					trusted[obj] = true
				}
			}
		}
	}
	// Check every assignment and var ValueSpec in the function body: any
	// non-trusted assignment or declaration (including zero-initialized `var d int`
	// or `var d = -100`) taints it (R6-1); a variable assigned only from
	// unix.Open/Openat/Handle.Fd becomes trusted.
	record := func(id *ast.Ident, rhs ast.Expr) {
		if id == nil || id.Name == "_" {
			return
		}
		obj := info.Defs[id]
		if obj == nil {
			obj = info.Uses[id]
		}
		if obj == nil {
			return
		}
		if rhs != nil && s.isTrustedDirFDExpr(info, rhs, trusted) {
			if !tainted[obj] {
				trusted[obj] = true
			}
		} else {
			delete(trusted, obj)
			tainted[obj] = true
		}
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			for i, name := range x.Names {
				var rhs ast.Expr
				if len(x.Values) == len(x.Names) {
					rhs = x.Values[i]
				} else if len(x.Values) == 1 && i == 0 {
					rhs = x.Values[0]
				}
				record(name, rhs)
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				id, ok := ast.Unparen(lhs).(*ast.Ident)
				if !ok {
					continue
				}
				var rhs ast.Expr
				if len(x.Rhs) == len(x.Lhs) {
					rhs = x.Rhs[i]
				} else if len(x.Rhs) == 1 && i == 0 {
					rhs = x.Rhs[0] // multi-value return like fd, err := unix.Openat(...)
				}
				record(id, rhs)
			}
		}
		return true
	})
	return trusted
}

// checkPassThrough: every declaration of internal/sys is the one of the same
// name in golang.org/x/sys/unix, or os.Geteuid or os.Getegid, and a function
// hands on what it is given. Native, FromNative, Text and JSONText return their argument. So a
// use of sys.X is checked where it is, as unix.X.
func (s *scanner) checkPassThrough(f *ast.File) (hits []string) {
	bad := func(n ast.Node, what string) {
		hits = append(hits, fmt.Sprintf("%s: internal/sys: %s", s.fset.Position(n.Pos()), what))
	}
	same := func(e ast.Expr, name string) bool {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != name {
			return false
		}
		x, ok := sel.X.(*ast.Ident)
		return ok && (x.Name == "unix" || x.Name == "os" && (name == "Geteuid" || name == "Getegid"))
	}
	for _, imp := range f.Imports {
		if p := imp.Path.Value; imp.Name != nil || p != `"os"` && p != `"golang.org/x/sys/unix"` {
			bad(imp, "import "+p)
		}
	}
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//go:") && c.Text != "//go:build linux || darwin" {
				bad(c, c.Text)
			}
		}
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch spec := spec.(type) {
				case *ast.ImportSpec:
				case *ast.TypeSpec:
					if !spec.Assign.IsValid() || !same(spec.Type, spec.Name.Name) {
						bad(spec, spec.Name.Name+" is not unix."+spec.Name.Name)
					}
				case *ast.ValueSpec:
					if d.Tok != token.CONST || len(spec.Names) != 1 || len(spec.Values) != 1 || !same(spec.Values[0], spec.Names[0].Name) {
						bad(spec, spec.Names[0].Name+" is not unix."+spec.Names[0].Name)
					}
				}
			}
		case *ast.FuncDecl:
			var params []string
			for _, field := range d.Type.Params.List {
				for _, n := range field.Names {
					params = append(params, n.Name)
				}
			}
			named := func(args []ast.Expr) bool {
				return slices.EqualFunc(args, params, func(a ast.Expr, p string) bool {
					id, ok := a.(*ast.Ident)
					return ok && id.Name == p
				})
			}
			ok := false
			if d.Recv == nil && d.Body != nil && len(d.Body.List) == 1 {
				if ret, isRet := d.Body.List[0].(*ast.ReturnStmt); isRet && len(ret.Results) == 1 {
					if call, isCall := ret.Results[0].(*ast.CallExpr); isCall {
						ok = same(call.Fun, d.Name.Name) && named(call.Args) && !call.Ellipsis.IsValid()
					} else {
						ok = slices.Contains([]string{"Native", "FromNative", "Text", "JSONText"}, d.Name.Name) && named(ret.Results)
					}
				}
			}
			if !ok {
				bad(d, d.Name.Name+" does more than unix."+d.Name.Name+" with the same arguments")
			}
		}
	}
	return hits
}

// check type-checks one package's files and returns what breaks the rule, and
// every watched use (for SCH_AMBIENT_DUMP).
func (s *scanner) check(pkgPath string, files []*ast.File) (hits []string, uses []use, err error) {
	info := &types.Info{
		Defs:  map[*ast.Ident]types.Object{},
		Uses:  map[*ast.Ident]types.Object{},
		Types: map[ast.Expr]types.TypeAndValue{},
	}
	conf := types.Config{Importer: s.imp, Sizes: s.sizes}
	if _, err := conf.Check(pkgPath, s.fset, files, info); err != nil {
		return nil, nil, fmt.Errorf("type-checking %s: %v", pkgPath, err)
	}
	if pkgPath == sysPkg {
		for _, f := range files {
			hits = append(hits, s.checkPassThrough(f)...)
			ast.Inspect(f, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && s.key(info.Uses[id]) != "" {
					uses = append(uses, use{s.key(info.Uses[id]), "internal/sys", s.fset.Position(id.Pos()).String()})
				}
				return true
			})
		}
		return hits, uses, nil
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
			if imp.Name != nil && imp.Name.Name == "_" && watched {
				hits = append(hits, fmt.Sprintf("%s: blank import of watched package %q runs unreviewed init", pos, path))
			}
			if !watched && !pure && !strings.HasPrefix(path, modulePath+"/") {
				hits = append(hits, fmt.Sprintf("%s: import %q is not reviewed: add it to purePkgs (with why) or watchedPkgs", pos, path))
			}
		}
		for _, d := range f.Decls {
			decl := funcScope(d)
			scope := r + "." + decl
			called := map[*ast.Ident]*ast.CallExpr{}
			assigned := map[*ast.Ident]ast.Expr{} // selector field ident -> RHS of assignment
			inLit := map[ast.Node]bool{}          // nodes nested inside an *ast.FuncLit
			trustedFDs := s.collectTrustedFDs(info, d)

			// Single-pass pre-scan for calls, struct-field assignments, and FuncLit nesting.
			ast.Inspect(d, func(n ast.Node) bool {
				if n == nil {
					return false
				}
				if fl, ok := n.(*ast.FuncLit); ok {
					ast.Inspect(fl.Body, func(c ast.Node) bool {
						if c != nil {
							inLit[c] = true
						}
						return true
					})
				}
				switch x := n.(type) {
				case *ast.CallExpr:
					switch fun := ast.Unparen(x.Fun).(type) {
					case *ast.Ident:
						called[fun] = x
					case *ast.SelectorExpr:
						called[fun.Sel] = x
					}
				case *ast.AssignStmt:
					if len(x.Lhs) == len(x.Rhs) {
						for i, lhs := range x.Lhs {
							if sel, ok := ast.Unparen(lhs).(*ast.SelectorExpr); ok {
								assigned[sel.Sel] = x.Rhs[i]
							}
						}
					}
				}
				return true
			})

			sawCmdRun := ""
			sawCmdDirOK := false
			sawCmdEnvOK := false

			ast.Inspect(d, func(n ast.Node) bool {
				// R5-1 class 5: refuse /proc/.../{environ,cwd} and bare "environ" path literals.
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if tv, ok := info.Types[lit]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
						sv := constant.StringVal(tv.Value)
						if procEnvCwdPat.MatchString(sv) || strings.EqualFold(sv, "environ") {
							hits = append(hits, fmt.Sprintf("%s: procfs environment/cwd path literal %q is refused in root code", s.fset.Position(lit.Pos()), sv))
						}
					}
				}
				// Check trust.frame{fd: ...} composite literals never smuggle an untrusted fd.
				if cl, ok := n.(*ast.CompositeLit); ok {
					if tv, ok := info.Types[cl]; ok && isTrustType(tv.Type, "frame", "Handle", "Resolver") {
						for _, el := range cl.Elts {
							if kv, ok := el.(*ast.KeyValueExpr); ok {
								if kid, ok := kv.Key.(*ast.Ident); ok && kid.Name == "fd" {
									if !s.isTrustedDirFDExpr(info, kv.Value, trustedFDs) {
										hits = append(hits, fmt.Sprintf("%s: %s.fd initialized from an untrusted descriptor (in %s)", s.fset.Position(kv.Value.Pos()), tv.Type, scope))
									}
								}
							}
						}
					}
				}
				// R5-1 class 2: refuse deny-listed methods reached via interfaces or type parameters.
				// Also R5-1 class 3: refuse untrusted fd args passed to module-internal *fd helpers.
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
						obj := info.Uses[sel.Sel]
						if denyInterfaceMethods[sel.Sel.Name] && s.key(obj) == "" {
							if fn, ok := obj.(*types.Func); ok {
								if recv := fn.Type().(*types.Signature).Recv(); recv != nil {
									_, isIface := recv.Type().Underlying().(*types.Interface)
									_, isTP := recv.Type().(*types.TypeParam)
									nonMod := obj.Pkg() == nil || !strings.HasPrefix(obj.Pkg().Path(), modulePath+"/")
									if isIface || isTP || nonMod {
										hits = append(hits, fmt.Sprintf("%s: method %s called through interface/unreviewed receiver %s (in %s)", s.fset.Position(sel.Sel.Pos()), sel.Sel.Name, recv.Type(), scope))
									}
								}
							}
						}
						// Enforce time.Time.Format is called directly on .UTC() (I5-a).
						if s.key(obj) == "time.Time.Format" {
							utcOK := false
							if rc, ok := ast.Unparen(sel.X).(*ast.CallExpr); ok {
								if rsel, ok := ast.Unparen(rc.Fun).(*ast.SelectorExpr); ok && s.key(info.Uses[rsel.Sel]) == "time.Time.UTC" {
									utcOK = true
								}
							}
							if !utcOK {
								hits = append(hits, fmt.Sprintf("%s: time.Time.Format must be called on .UTC() so $TZ is never read", s.fset.Position(sel.Sel.Pos())))
							}
						}
					}
					// Check fd arguments passed to module-internal helper functions (e.g. openLock(-100), openLock(here())).
					var calleeObj types.Object
					switch fun := ast.Unparen(call.Fun).(type) {
					case *ast.Ident:
						calleeObj = info.Uses[fun]
					case *ast.SelectorExpr:
						calleeObj = info.Uses[fun.Sel]
					}
					if fn, ok := calleeObj.(*types.Func); ok && fn.Pkg() != nil && s.key(fn) == "" && strings.HasPrefix(fn.Pkg().Path(), modulePath+"/") {
						ps := fn.Type().(*types.Signature).Params()
						for i := 0; i < ps.Len() && i < len(call.Args); i++ {
							p := ps.At(i)
							if b, ok := p.Type().Underlying().(*types.Basic); ok && b.Info()&types.IsInteger != 0 && fdParam.MatchString(p.Name()) {
								if s.constValue(info, call.Args[i]) != nil {
									hits = append(hits, fmt.Sprintf("%s: %s called with a constant descriptor argument for %s", s.fset.Position(call.Args[i].Pos()), fn.Name(), p.Name()))
								} else if !s.isTrustedDirFDExpr(info, call.Args[i], trustedFDs) && !isOSFileFdConv(info, call.Args[i]) {
									hits = append(hits, fmt.Sprintf("%s: %s called with an untrusted descriptor argument for %s", s.fset.Position(call.Args[i].Pos()), fn.Name(), p.Name()))
								}
							}
						}
					}
				}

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
				if !allowedIn(a, r, decl) {
					hits = append(hits, fmt.Sprintf("%s: %s is allowed only in %v, not in %s", pos, k, a.in, scope))
				}
				// Enforced watched struct field assignments (R5-1 class 7: B20, B21).
				if a.assignConst != "" {
					rhs, ok := assigned[id]
					v := s.constValue(info, rhs)
					if !ok || v == nil || v.Kind() != constant.String || constant.StringVal(v) != a.assignConst {
						hits = append(hits, fmt.Sprintf("%s: %s must be assigned the constant %q (in %s)", pos, k, a.assignConst, scope))
					} else if k == "exec.Cmd.Dir" {
						sawCmdDirOK = true
					}
				}
				if len(a.assignVars) > 0 {
					rhs, ok := assigned[id]
					matched := false
					if ok && rhs != nil {
						if inScope(a.assignNonNilIn, r, decl) {
							if tv, ok := info.Types[rhs]; ok && !tv.IsNil() {
								matched = true
							}
						} else {
							var rhsObj types.Object
							switch rx := ast.Unparen(rhs).(type) {
							case *ast.Ident:
								rhsObj = info.Uses[rx]
							case *ast.SelectorExpr:
								rhsObj = info.Uses[rx.Sel]
							}
							if v, ok := rhsObj.(*types.Var); ok && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
								vKey := rel(v.Pkg().Path()) + "." + v.Name()
								matched = slices.Contains(a.assignVars, vKey)
							}
						}
					}
					if !matched {
						hits = append(hits, fmt.Sprintf("%s: %s must be assigned one of %v (in %s)", pos, k, a.assignVars, scope))
					} else if k == "exec.Cmd.Env" {
						sawCmdEnvOK = true
					}
				}

				fn, isFunc := obj.(*types.Func)
				if !isFunc {
					return true
				}
				if k == "exec.(*Cmd).Run" {
					sawCmdRun = pos
				}
				cwd, dirfd := pathParams(fn)
				if len(cwd) > 0 && a.cwdPath == 0 && !a.notPath {
					hits = append(hits, fmt.Sprintf("%s: %s takes a path relative to the working directory (argument %v): its entry must say cwdPath or notPath", pos, k, cwd))
				}
				// R5-1 class 1: refuse calling a scope-restricted watched function inside a closure (B06).
				if len(a.in) > 0 && inLit[id] {
					hits = append(hits, fmt.Sprintf("%s: %s called inside a closure may escape its allowed scope %v", pos, k, a.in))
				}
				call := called[id]
				if call == nil {
					// R5-1 class 1: refuse ANY watched function used as a value unless valueIn explicitly permits it (B05, X09).
					if len(a.valueIn) == 0 || !inScope(a.valueIn, r, decl) {
						hits = append(hits, fmt.Sprintf("%s: %s used as a value: cannot be leaked outside its call site", pos, k))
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
					// A constant must be absolute (and match constVals if specified);
					// a variable only where its entry says why it is.
					v := s.constValue(info, arg(a.cwdPath))
					abs := v != nil && v.Kind() == constant.String && strings.HasPrefix(constant.StringVal(v), "/")
					if (v != nil && !abs) || (v == nil && !inScope(a.varPathIn, r, decl)) {
						hits = append(hits, fmt.Sprintf("%s: %s with a path that is not a constant absolute path (in %s)", pos, k, scope))
					} else if v != nil && len(a.constVals) > 0 && !slices.Contains(a.constVals, constant.StringVal(v)) {
						hits = append(hits, fmt.Sprintf("%s: %s path constant %q must be one of %v (in %s)", pos, k, constant.StringVal(v), a.constVals, scope))
					}
				}
				if a.constArg > 0 {
					ae := arg(a.constArg)
					v := s.constValue(info, ae)
					if v == nil {
						hits = append(hits, fmt.Sprintf("%s: %s argument %d must be a constant", pos, k, a.constArg))
					} else {
						got := v.ExactString()
						if v.Kind() == constant.String {
							got = constant.StringVal(v)
						}
						if len(a.constVals) > 0 && !slices.Contains(a.constVals, got) {
							hits = append(hits, fmt.Sprintf("%s: %s argument %d value %s must be one of %v", pos, k, a.constArg, got, a.constVals))
						}
						if a.constIdent != "" {
							aid, ok := ast.Unparen(ae).(*ast.Ident)
							if !ok || aid.Name != a.constIdent {
								hits = append(hits, fmt.Sprintf("%s: %s argument %d must be the named constant %s", pos, k, a.constArg, a.constIdent))
							}
						}
					}
				}
				if !a.notPath {
					for _, i := range dirfd {
						ae := arg(i)
						if s.constValue(info, ae) != nil {
							hits = append(hits, fmt.Sprintf("%s: %s with a constant directory descriptor (AT_FDCWD resolves against the working directory)", pos, k))
						} else if !s.isTrustedDirFDExpr(info, ae, trustedFDs) {
							hits = append(hits, fmt.Sprintf("%s: %s directory descriptor argument %d is not a trusted handle or openat descriptor (in %s)", pos, k, i, scope))
						}
					}
				}
				return true
			})
			// R5-1 class 7 (B21): omitting cmd.Dir or cmd.Env in a function calling cmd.Run is refused.
			if sawCmdRun != "" {
				if !sawCmdDirOK {
					hits = append(hits, fmt.Sprintf("%s: exec.(*Cmd).Run requires exec.Cmd.Dir = \"/\" in %s", sawCmdRun, scope))
				}
				if !sawCmdEnvOK {
					hits = append(hits, fmt.Sprintf("%s: exec.(*Cmd).Run requires exec.Cmd.Env to be assigned a fixed env slice in %s", sawCmdRun, scope))
				}
			}
		}
	}
	return hits, uses, nil
}

// listedPkg is what the scan reads from go list -json.
type listedPkg struct {
	ImportPath, Dir, Export                                    string
	GoFiles, IgnoredGoFiles                                    []string
	CgoFiles, CFiles, CXXFiles, MFiles, HFiles, FFiles, SFiles []string
	SwigFiles, SwigCXXFiles, SysoFiles                         []string
	Error                                                      *struct{ Err string }
	Module                                                     *struct{ Path string }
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

// rootSidePackages lists cmd/sch and every package it imports, for goos/goarch,
// with -mod=readonly and export data built for each.
func rootSidePackages(t *testing.T, modRoot, goos, goarch string) []listedPkg {
	cmd := exec.Command(goTool(t), "list", "-mod=readonly", "-deps", "-export", "-json", "./cmd/sch")
	cmd.Dir = modRoot
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOFLAGS=-mod=readonly", "GOWORK=off", "GOTOOLCHAIN=local")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list for %s/%s: %v\n%s", goos, goarch, err, errb.String())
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
// of the floor missing, a dotted package path (scope prefix), a test helper
// compiled into sch, an unexpected third-party/nested module, a package with no
// Go file, or files the type-checker cannot see.
func checkPackageSet(mod []listedPkg, all []listedPkg) []string {
	var probs []string
	for _, p := range all {
		if p.Module != nil && p.Module.Path != modulePath && p.Module.Path != "golang.org/x/sys" {
			probs = append(probs, fmt.Sprintf("unexpected module %q (package %s) is not reviewed", p.Module.Path, p.ImportPath))
		}
	}
	have := map[string]bool{}
	for _, p := range mod {
		r := rel(p.ImportPath)
		have[r] = true
		if strings.Contains(r, ".") {
			probs = append(probs, fmt.Sprintf("%s: package path contains '.' (scope-prefix risk)", r))
		}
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

// checkUnbuiltGoFiles refuses any non-test .go file in IgnoredGoFiles that was
// never compiled across any of the four release targets (catches cgo / import "C"
// files hidden at CGO_ENABLED=0: R5-1 class 6, X02, S06).
func checkUnbuiltGoFiles(built, ignored map[string]map[string]bool) []string {
	var probs []string
	var pkgs []string
	for pkg := range ignored {
		pkgs = append(pkgs, pkg)
	}
	sort.Strings(pkgs)
	for _, pkg := range pkgs {
		var files []string
		for f := range ignored[pkg] {
			// Go builds a file with this name for Windows alone, whatever it says.
			// sch has no root half there.
			if strings.HasSuffix(f, "_windows.go") {
				continue
			}
			if !strings.HasSuffix(f, "_test.go") && !built[pkg][f] {
				files = append(files, f)
			}
		}
		sort.Strings(files)
		for _, f := range files {
			probs = append(probs, fmt.Sprintf("%s/%s: ignored across all four release targets (e.g. cgo or non-release build tag) and never scanned", pkg, f))
		}
	}
	return probs
}

func TestRootSideReadsNoEnvironmentOrCwd(t *testing.T) {
	modRoot := moduleRoot(t)
	// R5-2: a vendor/ directory would ship from a build omitting -mod=readonly.
	if _, err := os.Stat(filepath.Join(modRoot, "vendor")); !os.IsNotExist(err) {
		t.Errorf("vendor/ directory must not exist (R5-2): stat err=%v", err)
	}
	used := map[string]bool{}
	dump := map[string]map[string]bool{}
	scanners := map[string]*scanner{}
	mods := map[string][]listedPkg{}
	alls := map[string][]listedPkg{}
	builtFiles := map[string]map[string]bool{}
	ignoredFiles := map[string]map[string]bool{}

	for _, tgt := range releaseTargets {
		goos, goarch := tgt[0], tgt[1]
		label := goos + "/" + goarch
		pkgs := rootSidePackages(t, modRoot, goos, goarch)
		exports := map[string]string{}
		var mod []listedPkg
		for _, p := range pkgs {
			exports[p.ImportPath] = p.Export
			if p.Module != nil && p.Module.Path == modulePath {
				mod = append(mod, p)
			}
		}
		for _, prob := range checkPackageSet(mod, pkgs) {
			t.Errorf("%s: %s", label, prob)
		}
		s := newScanner(exports, goarch)
		scanners[label], mods[label], alls[label] = s, mod, pkgs
		files := 0
		for _, p := range mod {
			r := rel(p.ImportPath)
			if builtFiles[r] == nil {
				builtFiles[r] = map[string]bool{}
			}
			if ignoredFiles[r] == nil {
				ignoredFiles[r] = map[string]bool{}
			}
			for _, name := range p.IgnoredGoFiles {
				ignoredFiles[r][name] = true
			}
			var fs []*ast.File
			for _, name := range p.GoFiles {
				builtFiles[r][name] = true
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
				t.Errorf("%s: %s", label, h)
			}
			for _, u := range uses {
				used[u.key] = true
				if dump[u.key] == nil {
					dump[u.key] = map[string]bool{}
				}
				dump[u.key][u.scope] = true
			}
		}
		t.Logf("%s: %d module packages, %d files scanned", label, len(mod), files)
	}
	for _, prob := range checkUnbuiltGoFiles(builtFiles, ignoredFiles) {
		t.Error(prob)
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
	// the linux/amd64 export data on every host (syscall.Getcwd, review 4's A02,
	// exists only on linux).
	t.Run("CONTROL", func(t *testing.T) {
		ambientControls(t, scanners["linux/amd64"], mods["linux/amd64"], alls["linux/amd64"])
	})
}

// ambientControls drives the real checker: each case below must be refused
// with the reason given (review 4's A01-A15, review 3's N11a-d, and review 5's
// R5-1 bypasses B01-B31 / X03-X11 / S06 / S09), the allowed shapes must pass,
// and the package-set / unbuilt-file checks must notice lost or unbuilt files.
func ambientControls(t *testing.T, s *scanner, mod, all []listedPkg) {
	m := modulePath + "/"
	cases := []struct{ id, pkg, src, want string }{
		{"project-net.Listen", m + "internal/root", "package root\nimport \"net\"\nfunc unrelated() { net.Listen(\"tcp4\", \"127.0.0.1:0\") }\n", "net.Listen is allowed only in"},
		{"project-os.RemoveAll", m + "internal/root", "package root\nimport \"os\"\nfunc unrelated() { os.RemoveAll(\"/tmp\") }\n", "os.RemoveAll is allowed only in"},
		{"project-syscall.Exec", m + "internal/root", "package root\nimport \"syscall\"\nfunc unrelated() { syscall.Exec(\"/bin/true\", nil, nil) }\n", "syscall.Exec is allowed only in"},
		// Review 4 bypasses & Review 3 N11a-d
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
		{"import", m + "internal/root", "package root\nimport \"container/list\"\nvar _ = list.New\n", "is not reviewed"},
		{"syscall", m + "internal/trust", "package trust\nimport \"syscall\"\nfunc readLinkFD(n uintptr) { syscall.Syscall(n, 0, 0, 0) }\n", "must be a constant"},

		// Review 5 R5-1 bypass classes (B01..B31, X04..X11)
		{"B01-iface", m + "internal/safefs", "package safefs\nimport \"os\"\nfunc poc5(f *os.File) error { var x interface{ Chdir() error } = f; return x.Chdir() }\n", "called through interface"},
		{"B02-generic", m + "internal/safefs", "package safefs\nimport \"os\"\nfunc g[T interface{ Chdir() error }](x T) error { return x.Chdir() }\nfunc poc5(f *os.File) error { return g(f) }\n", "called through interface"},
		{"B05-leak-val", m + "cmd/sch", "package main\nimport \"os\"\nvar leak func(string) string\nfunc cmdApply() { leak = os.Getenv }\n", "used as a value"},
		{"B06-leak-lit", m + "cmd/sch", "package main\nimport \"os\"\nvar leak func(string) string\nfunc cmdApply() { leak = func(k string) string { return os.Getenv(k) } }\n", "called inside a closure"},
		// internal/sys stands for golang.org/x/sys/unix, and is nothing more.
		{"SYS1-at", m + "internal/trust", "package trust\nimport unix \"" + sysPkg + "\"\nfunc poc() { unix.Openat(-100, \"x\", unix.O_RDONLY, 0) }\n", "constant directory descriptor"},
		{"SYS2-cwd", m + "internal/root", "package root\nimport unix \"" + sysPkg + "\"\nfunc poc(name string) { unix.Open(name, unix.O_RDONLY, 0) }\n", "unix.Open is allowed only in"},
		{"SYS3-constant", sysPkg, "package sys\nimport \"golang.org/x/sys/unix\"\nfunc Openat(dirfd int, name string, flags int, mode uint32) (int, error) { return unix.Openat(-100, name, flags, mode) }\n", "Openat does more than unix.Openat"},
		{"SYS4-swapped", sysPkg, "package sys\nimport \"golang.org/x/sys/unix\"\nfunc Renameat(olddirfd int, oldname string, newdirfd int, newname string) error { return unix.Renameat(newdirfd, newname, olddirfd, oldname) }\n", "Renameat does more than unix.Renameat"},
		{"SYS5-other", sysPkg, "package sys\nimport \"golang.org/x/sys/unix\"\nfunc Fsync(fd int) error { return unix.Close(fd) }\n", "Fsync does more than unix.Fsync"},
		{"SYS6-more", sysPkg, "package sys\nimport \"golang.org/x/sys/unix\"\nfunc Fsync(fd int) error { unix.Chdir(\"x\"); return unix.Fsync(fd) }\n", "Fsync does more than unix.Fsync"},
		{"SYS7-value", sysPkg, "package sys\nimport \"golang.org/x/sys/unix\"\nconst O_RDONLY = unix.O_RDWR\n", "O_RDONLY is not unix.O_RDONLY"},
		{"SYS8-os", sysPkg, "package sys\nimport \"os\"\nfunc Getwd() (string, error) { return os.Getwd() }\n", "Getwd does more than unix.Getwd"},
		{"SYS9-import", sysPkg, "package sys\nimport \"io\"\nvar EOF = io.EOF\n", "import \"io\""},
		{"statx-scope", m + "internal/root", "package root\nimport \"golang.org/x/sys/unix\"\nfunc other() { unix.Statx(-100, \"file\", unix.AT_SYMLINK_NOFOLLOW, 0, nil) }\n", "unix.Statx is allowed only in"},
		{"statx-follow", m + "internal/root", "package root\nimport \"golang.org/x/sys/unix\"\nfunc checkIndependentCopy() { unix.Statx(-100, \"file\", 0, 0, nil) }\n", "argument 3 value"},
		{"statx-dirfd", m + "internal/root", "package root\nimport \"golang.org/x/sys/unix\"\nfunc checkIndependentCopy() { unix.Statx(-100, \"file\", unix.AT_SYMLINK_NOFOLLOW, 0, nil) }\n", "constant directory descriptor"},
		{"B14-var-atfdcwd", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nfunc poc5() { d := -100; unix.Openat(d, \"record.json\", unix.O_RDONLY, 0) }\n", "not a trusted handle or openat descriptor"},
		{"B15-fn-atfdcwd", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nfunc here() int { return -100 }\nfunc poc5() { unix.Mkdirat(here(), \"made\", 0o755) }\n", "not a trusted handle or openat descriptor"},
		{"B15b-helper-constfd", m + "internal/root", "package root\nfunc openLock(dirfd int) {}\nfunc poc5() { openLock(-100) }\n", "constant descriptor argument"},
		{"B15c-helper-fnfd", m + "internal/root", "package root\nfunc here() int { return -100 }\nfunc openLock(dirfd int) {}\nfunc poc5() { openLock(here()) }\n", "untrusted descriptor argument"},
		{"B15d-unnamed-param", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nfunc poc5(x int) { unix.Openat(x, \"record.json\", unix.O_RDONLY, 0) }\n", "not a trusted handle or openat descriptor"},
		{"B16-proc-cwd", m + "internal/root", "package root\nfunc poc5() string { return \"/proc/self/cwd\" }\n", "procfs environment/cwd path literal"},
		{"B17-proc-env", m + "internal/root", "package root\nfunc poc5() string { return \"environ\" }\n", "procfs environment/cwd path literal"},
		{"B18-open-env", m + "internal/proc", "package proc\nimport \"os\"\nfunc markListed() { os.Open(\"/proc/self/environ\") }\n", "path constant"},
		{"B19-chdir-tmp", m + "cmd/sch", "package main\nimport \"os\"\nfunc cmdRootApply() { os.Chdir(\"/tmp\") }\n", "path constant"},
		{"B20-cmd-dir", m + "internal/proc", "package proc\nimport \"os/exec\"\nfunc RunTrusted(cmd *exec.Cmd) { cmd.Dir = \"tmp\" }\n", "must be assigned the constant"},
		{"B21-cmd-env-nil", m + "internal/proc", "package proc\nimport \"os/exec\"\nfunc RunTrusted(cmd *exec.Cmd) { cmd.Env = nil }\n", "must be assigned one of"},
		{"B21b-cmd-omit-env", m + "internal/proc", "package proc\nimport \"os/exec\"\nfunc RunTrusted(cmd *exec.Cmd) { cmd.Dir = \"/\"; cmd.Run() }\n", "requires exec.Cmd.Env"},
		{"B21c-cmd-omit-dir", m + "internal/proc", "package proc\nimport \"os/exec\"\nvar Env = []string{\"PATH=/bin\"}\nfunc RunTrusted(cmd *exec.Cmd) { cmd.Env = Env; cmd.Run() }\n", "requires exec.Cmd.Dir"},
		{"B22-syscall-59", m + "internal/trust", "package trust\nimport \"syscall\"\nfunc readLinkFD() { syscall.Syscall(59, 0, 0, 0) }\n", "must be one of"},
		{"B22b-syscall-unamed", m + "internal/trust", "package trust\nimport \"syscall\"\nfunc readLinkFD() { syscall.Syscall(551, 0, 0, 0) }\n", "must be the named constant sysFreadlink"},
		{"B22c-syscall-elsewhere", m + "internal/trust", "package trust\nimport \"syscall\"\nconst sysFreadlink = 551\nfunc aclOf() { syscall.Syscall(sysFreadlink, 0, 0, 0) }\n", "syscall.Syscall is allowed only in"},
		// MAC1-6 / decision 32: the second raw trap, fgetattrlist (228), is
		// pinned as freadlink is: one function, one named constant, one value.
		{"M01-syscall6-var", m + "internal/trust", "package trust\nimport \"syscall\"\nfunc aclOf(n uintptr) { syscall.Syscall6(n, 0, 0, 0, 0, 0, 0) }\n", "must be a constant"},
		{"M02-syscall6-59", m + "internal/trust", "package trust\nimport \"syscall\"\nfunc aclOf() { syscall.Syscall6(59, 0, 0, 0, 0, 0, 0) }\n", "must be one of"},
		{"M03-syscall6-unnamed", m + "internal/trust", "package trust\nimport \"syscall\"\nfunc aclOf() { syscall.Syscall6(228, 0, 0, 0, 0, 0, 0) }\n", "must be the named constant sysFgetattrlist"},
		{"M04-syscall6-elsewhere", m + "internal/trust", "package trust\nimport \"syscall\"\nconst sysFgetattrlist = 228\nfunc readLinkFD() { syscall.Syscall6(sysFgetattrlist, 0, 0, 0, 0, 0, 0) }\n", "syscall.Syscall6 is allowed only in"},
		{"M05-syscall6-other-pkg", m + "internal/safefs", "package safefs\nimport \"syscall\"\nconst sysFgetattrlist = 228\nfunc aclOf() { syscall.Syscall6(sysFgetattrlist, 0, 0, 0, 0, 0, 0) }\n", "syscall.Syscall6 is allowed only in"},
		{"M06-rawsyscall6", m + "internal/trust", "package trust\nimport \"syscall\"\nconst sysFgetattrlist = 228\nfunc aclOf() { syscall.RawSyscall6(sysFgetattrlist, 0, 0, 0, 0, 0, 0) }\n", "syscall.RawSyscall6"},
		{"M07-unix-syscall6", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nconst sysFgetattrlist = 228\nfunc aclOf() { unix.Syscall6(sysFgetattrlist, 0, 0, 0, 0, 0, 0) }\n", "unix.Syscall6"},
		{"B23-scope-prefix", m + "cmd/sch.cmdApply", "package x\nimport \"os\"\nfunc Get(k string) string { return os.Getenv(k) }\n", "os.Getenv is allowed only in"},
		{"B24-varpath-prefix", m + "internal/proc.command", "package x\nimport (\n\t\"context\"\n\t\"os/exec\"\n)\nfunc F(ctx context.Context, p string) { exec.CommandContext(ctx, p) }\n", "exec.CommandContext is allowed only in"},
		{"B31-flag-parse", m + "cmd/sch", "package main\nimport \"flag\"\nfunc poc5() { flag.Parse() }\n", "flag.Parse"},
		{"X11-blank-watched", m + "internal/root", "package root\nimport _ \"os/exec\"\n", "blank import of watched package"},
		{"clock-outside-npm", m + "internal/verify", "package verify\nimport \"time\"\nfunc other() { _ = time.Now() }\n", "time.Now is allowed only in"},
		{"seconds-outside-pip", m + "internal/verify", "package verify\nimport \"time\"\nfunc other(t time.Time) { _ = t.Unix() }\n", "time.Time.Unix is allowed only in"},
		{"millis-outside-npm", m + "internal/verify", "package verify\nimport \"time\"\nfunc other(t time.Time) { _ = t.UnixMilli() }\n", "time.Time.UnixMilli is allowed only in"},
		{"I5a-format-local", m + "internal/safefs", "package safefs\nimport \"time\"\nfunc CopyBeside() string { return time.Now().Format(\"2006\") }\n", "must be called on .UTC()"},
		// Review 6 R6-1 controls: 2-type-param method receiver masquerading as
		// package-level function, non-allowlisted os.Getenv key in cmdApply, and
		// untrusted fd initialized via var ValueSpec.
		{"R6-1a-indexlist-recv", m + "cmd/sch", "package main\nimport \"os\"\ntype G[A, B any] struct{}\nfunc (G[A, B]) cmdApply() string { return os.Getenv(\"SUDO_UID\") }\n", "os.Getenv is allowed only in"},
		{"R6-1b-getenv-key", m + "cmd/sch", "package main\nimport \"os\"\nfunc cmdApply() string { return os.Getenv(\"HOME\") }\n", "must be one of"},
		{"R6-1c-valuespec-fd", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nfunc poc6(dirfd int, cond bool) { var d = -100; if cond { d, _ = unix.Openat(dirfd, \"x\", unix.O_RDONLY, 0) }; unix.Openat(d, \"y\", unix.O_RDONLY, 0) }\n", "not a trusted handle or openat descriptor"},
		{"R6-1d-valuespec-const-fd", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nfunc poc6() { var d = -100; unix.Openat(d, \"x\", unix.O_RDONLY, 0) }\n", "not a trusted handle or openat descriptor"},
		// Step 3C-2 controls: probe.runTool cannot pass nil Env; os.Environ only in probe.readUserEnv.
		{"P01-probe-cmd-env-nil", m + "internal/probe", "package probe\nimport \"os/exec\"\nfunc runTool(cmd *exec.Cmd) { cmd.Dir = \"/\"; cmd.Env = nil; cmd.Run() }\n", "must be assigned one of"},
		{"P02-environ-in-root", m + "internal/root", "package root\nimport \"os\"\nfunc f() []string { return os.Environ() }\n", "os.Environ is allowed only in"},
		{"P03-environ-in-probe-other", m + "internal/probe", "package probe\nimport \"os\"\nfunc Run() []string { return os.Environ() }\n", "os.Environ is allowed only in"},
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
		{"ok-at-local", m + "internal/trust", "package trust\nimport \"golang.org/x/sys/unix\"\nfunc f(dirfd int) { fd, _ := unix.Openat(dirfd, \"x\", unix.O_RDONLY, 0); unix.Readlinkat(fd, \"\", nil) }\n"},
		{"ok-cmd-run", m + "internal/proc", "package proc\nimport \"os/exec\"\nvar Env = []string{\"PATH=/bin\"}\nfunc RunTrusted(cmd *exec.Cmd) { cmd.Dir = \"/\"; cmd.Env = Env; cmd.Run() }\n"},
		{"ok-utc", m + "internal/safefs", "package safefs\nimport \"time\"\nfunc CopyBeside() string { return time.Now().UTC().Format(\"2006\") }\n"},
		{"ok-syscall", m + "internal/trust", "package trust\nimport \"syscall\"\nconst sysFreadlink = 551\nfunc readLinkFD() { syscall.Syscall(sysFreadlink, 0, 0, 0) }\n"},
		{"ok-syscall6", m + "internal/trust", "package trust\nimport \"syscall\"\nconst sysFgetattrlist = 228\nfunc aclOf() { syscall.Syscall6(sysFgetattrlist, 0, 0, 0, 0, 0, 0) }\n"},
	} {
		f, err := parser.ParseFile(s.fset, c.id+".go", c.src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if hits, _, err := s.check(c.pkg, []*ast.File{f}); err != nil || len(hits) != 0 {
			t.Errorf("CONTROL %s: an allowed shape was refused: %q %v", c.id, hits, err)
		}
	}
	// A14, A15, X03, X04, S06, S09: package-set and unbuilt-file checks.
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
	if probs := checkPackageSet(mod, all); len(probs) != 0 {
		t.Errorf("CONTROL: the real package set has problems: %q", probs)
	}
	for _, lost := range [][]string{{"internal/projectscan"}, {"internal/wrapper"}, {"internal/trust", "internal/wrapper"}, {"cmd/sch"}} {
		probs := strings.Join(checkPackageSet(drop(lost...), all), "\n")
		for _, n := range lost {
			if !strings.Contains(probs, n+": missing") {
				t.Errorf("CONTROL: dropping %v went unnoticed: %q", lost, probs)
			}
		}
	}
	// S09: internal/testfs compiled into sch is caught.
	withTestfs := append(append([]listedPkg(nil), mod...), listedPkg{ImportPath: m + "internal/testfs", GoFiles: []string{"testfs.go"}})
	if probs := strings.Join(checkPackageSet(withTestfs, all), "\n"); !strings.Contains(probs, "internal/testfs") {
		t.Errorf("CONTROL S09: testfs in package set went unnoticed: %q", probs)
	}
	// X04: dotted package path is caught by checkPackageSet as well as inScope.
	withDotted := append(append([]listedPkg(nil), mod...), listedPkg{ImportPath: m + "cmd/sch.cmdApply", GoFiles: []string{"x.go"}})
	if probs := strings.Join(checkPackageSet(withDotted, all), "\n"); !strings.Contains(probs, "contains '.'") {
		t.Errorf("CONTROL X04: dotted package path went unnoticed: %q", probs)
	}
	// X03: nested/unexpected module is caught locally.
	withNested := append(append([]listedPkg(nil), all...), listedPkg{ImportPath: m + "internal/envx", Module: &struct{ Path string }{Path: m + "internal/envx"}})
	if probs := strings.Join(checkPackageSet(mod, withNested), "\n"); !strings.Contains(probs, "unexpected module") {
		t.Errorf("CONTROL X03: nested module went unnoticed: %q", probs)
	}
	// X02 / S06: non-test file ignored across all 4 targets (e.g. cgo) is caught.
	probs := strings.Join(checkUnbuiltGoFiles(
		map[string]map[string]bool{"internal/root": {"apply.go": true}},
		map[string]map[string]bool{"internal/root": {"apply.go": true, "zz_cgo.go": true, "zz_cgo_test.go": true, "zz_windows.go": true}},
	), "\n")
	if !strings.Contains(probs, "internal/root/zz_cgo.go") || strings.Contains(probs, "apply.go") || strings.Contains(probs, "_test.go") || strings.Contains(probs, "_windows.go") {
		t.Errorf("CONTROL X02/S06: unbuilt Go file check wrong: %q", probs)
	}
}

// TestRootNeverImportsProbe keeps tool probes and project inspection out
// of root-side packages and privileged apply/remove paths on every target.
func TestRootNeverImportsProbe(t *testing.T) {
	modRoot := moduleRoot(t)
	for _, tgt := range releaseTargets {
		goos, goarch := tgt[0], tgt[1]
		cmd := exec.Command("go", "list", "-mod=readonly", "-deps", "./internal/root", "./internal/plan", "./internal/safefs", "./internal/trust", "./internal/proc")
		cmd.Dir = modRoot
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s/%s: go list: %v\n%s", goos, goarch, err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if dep := strings.TrimSpace(line); userOnlyPackage(dep) {
				t.Fatalf("%s/%s: root-side packages must never import %s", goos, goarch, dep)
			}
		}
	}
	// Also prove cmd/sch's privileged apply and remove paths never
	// reach user-only packages, following calls (S3C2-8, Z26): every function,
	// method and package-level variable of cmd/sch they use, what those use in
	// turn, and every value such a variable is given outside tests. Resolved by
	// the type checker, on every release target.
	for _, tgt := range releaseTargets {
		goos, goarch := tgt[0], tgt[1]
		pkgs := rootSidePackages(t, modRoot, goos, goarch)
		exports := map[string]string{}
		var main *listedPkg
		for i, p := range pkgs {
			exports[p.ImportPath] = p.Export
			if p.ImportPath == modulePath+"/cmd/sch" {
				main = &pkgs[i]
			}
		}
		if main == nil {
			t.Fatalf("%s/%s: cmd/sch not listed", goos, goarch)
		}
		s := newScanner(exports, goarch)
		var files []*ast.File
		for _, name := range main.GoFiles {
			f, err := parser.ParseFile(s.fset, filepath.Join(main.Dir, name), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
		bad, seen, err := probeReach(s, main.ImportPath, files, "cmdRootApply", "rootHalf", "cmdRootRemove", "rootRemoveHalf")
		if err != nil {
			t.Fatalf("%s/%s: %v", goos, goarch, err)
		}
		for _, b := range bad {
			t.Errorf("%s/%s: %s", goos, goarch, b)
		}
		if !seen["cmdRootApply"] || !seen["rootHalf"] || !seen["exit"] {
			t.Fatalf("CONTROL %s/%s: the walk did not start at cmdRootApply and rootHalf or reach exit (saw %v)", goos, goarch, seen)
		}
	}
	probeReachControls(t, modRoot)
}

func userOnlyPackage(pkg string) bool {
	return pkg == modulePath+"/internal/probe" || pkg == modulePath+"/internal/projectscan"
}

// probeReach type-checks a package main and walks from the named functions
// through every function, method and package-level variable of the package
// they use (a variable's initializer and every value assigned to it), and
// returns each use of a user-only package, with the chain that reaches it.
func probeReach(s *scanner, pkgPath string, files []*ast.File, entries ...string) (bad []string, seen map[string]bool, err error) {
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: s.imp, Sizes: s.sizes}
	pkg, err := conf.Check(pkgPath, s.fset, files, info)
	if err != nil {
		return nil, nil, err
	}
	bodies := map[types.Object][]ast.Node{}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if obj := info.Defs[d.Name]; obj != nil && d.Body != nil {
					bodies[obj] = append(bodies[obj], d.Body)
				}
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for _, n := range vs.Names {
							if obj := info.Defs[n]; obj != nil {
								for _, v := range vs.Values {
									bodies[obj] = append(bodies[obj], v)
								}
							}
						}
					}
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok && len(as.Lhs) == len(as.Rhs) {
				for i, l := range as.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						if v, ok := info.Uses[id].(*types.Var); ok && v.Parent() == pkg.Scope() {
							bodies[v] = append(bodies[v], as.Rhs[i])
						}
					}
				}
			}
			return true
		})
	}
	seen = map[string]bool{}
	type item struct {
		obj   types.Object
		chain string
	}
	var queue []item
	visited := map[types.Object]bool{}
	for _, e := range entries {
		obj := pkg.Scope().Lookup(e)
		if obj == nil {
			return nil, seen, fmt.Errorf("%s has no %s", pkgPath, e)
		}
		visited[obj] = true
		queue = append(queue, item{obj, e})
	}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		seen[declName(it.obj)] = true
		for _, body := range bodies[it.obj] {
			ast.Inspect(body, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				obj := info.Uses[id]
				if obj == nil {
					return true
				}
				if pn, ok := obj.(*types.PkgName); ok && userOnlyPackage(pn.Imported().Path()) {
					bad = append(bad, fmt.Sprintf("%s: %s reaches %s", s.fset.Position(id.Pos()), it.chain, rel(pn.Imported().Path())))
					return true
				}
				if obj.Pkg() == nil {
					return true
				}
				if userOnlyPackage(obj.Pkg().Path()) {
					bad = append(bad, fmt.Sprintf("%s: %s reaches %s.%s", s.fset.Position(id.Pos()), it.chain, obj.Pkg().Name(), obj.Name()))
					return true
				}
				if obj.Pkg() == pkg && !visited[obj] && bodies[obj] != nil {
					visited[obj] = true
					queue = append(queue, item{obj, it.chain + " -> " + declName(obj)})
				}
				return true
			})
		}
	}
	return bad, seen, nil
}

// declName is a function's or variable's name, a method's as T.m.
func declName(o types.Object) string {
	if f, ok := o.(*types.Func); ok {
		if r := f.Type().(*types.Signature).Recv(); r != nil {
			t := r.Type()
			if p, ok := t.(*types.Pointer); ok {
				t = p.Elem()
			}
			if n, ok := t.(*types.Named); ok {
				return n.Obj().Name() + "." + f.Name()
			}
		}
	}
	return o.Name()
}

// probeReachControls: the walk finds internal/probe behind a helper, a
// package-level variable assigned a function, a method and a variable set in
// another function (Z26: rootHalf calling runProbe through a helper), and does
// not report a function the entry points never reach.
func probeReachControls(t *testing.T, modRoot string) {
	pkgs := rootSidePackages(t, modRoot, "linux", "amd64")
	exports := map[string]string{}
	for _, p := range pkgs {
		exports[p.ImportPath] = p.Export
	}
	src := `package main
import "` + modulePath + `/internal/probe"
import "` + modulePath + `/internal/projectscan"
var runProbe = probe.Run
var hook func()
type T struct{}
func (T) m() { _ = runProbe }
func setHook() { hook = func() { _ = probe.SkippedProtections } }
func helper() { hook(); _ = projectscan.Inspect }
func cmdRootApply() { helper(); T{}.m() }
func rootHalf() { setHook() }
func exit() {}
func userOnly() { _ = probe.Run }
func main() { userOnly() }
`
	s := newScanner(exports, "amd64")
	f, err := parser.ParseFile(s.fset, "control.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	bad, seen, err := probeReach(s, "control/main", []*ast.File{f}, "cmdRootApply", "rootHalf")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(bad, "\n")
	for _, want := range []string{
		"cmdRootApply -> T.m -> runProbe reaches internal/probe",
		"rootHalf -> setHook reaches probe.SkippedProtections",
		"cmdRootApply -> helper reaches projectscan.Inspect",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("CONTROL: the walk missed %q:\n%s", want, got)
		}
	}
	if seen["userOnly"] || strings.Contains(got, "userOnly") {
		t.Errorf("CONTROL: an unreached function was walked:\n%s", got)
	}
}
