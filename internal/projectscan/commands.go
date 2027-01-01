//go:build linux || darwin || windows

package projectscan

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// word is one word of a command as the shell passes it on. redirect is < or >
// for the file name of a redirection.
type word struct {
	text     string
	redirect byte
}

type shellFrame struct {
	command        []word
	text           []byte
	open           bool
	quote, by, arg byte
}

// simpleCommands splits a line at the operators of sh, or of cmd on Windows. It
// expands nothing. What a substitution in a word prints is unknown and left out.
func simpleCommands(line string, windows bool) (out [][]word) {
	var f shellFrame
	var outer []shellFrame
	endWord := func() {
		if f.open {
			f.command = append(f.command, word{string(f.text), f.arg})
			f.arg = 0
		}
		f.text, f.open = nil, false
	}
	endCommand := func() {
		endWord()
		if f.arg = 0; len(f.command) > 0 {
			out = append(out, f.command)
			f.command = nil
		}
	}
	leave := func() {
		endCommand()
		by := f.by
		f, outer = outer[len(outer)-1], outer[:len(outer)-1]
		f.open = f.open || by != '('
	}
	put := func(c byte) { f.text, f.open = append(f.text, c), true }
	for i := 0; i < len(line); i++ {
		c, next := line[i], byte(0)
		if i+1 < len(line) {
			next = line[i+1]
		}
		switch {
		case f.quote == '\'':
			if c == '\'' {
				f.quote = 0
			} else {
				put(c)
			}
		case !windows && c == '\\' && next != 0:
			i++
			if f.quote == '"' && !strings.ContainsRune("\"\\$`\n", rune(next)) {
				put(c)
			}
			if next != '\n' {
				put(next)
			}
		case windows && c == '^' && f.quote == 0 && next != 0:
			i++
			put(next)
		case !windows && c == '`' && f.by == '`':
			leave()
		case !windows && (c == '`' || c == '$' && next == '('):
			outer = append(outer, f)
			f = shellFrame{by: c}
			if c == '$' {
				i++
			}
		case c == '"' && f.quote != 0:
			f.quote = 0
		case f.quote != 0:
			put(c)
		case c == '"' || c == '\'' && !windows:
			f.quote, f.open = c, true
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
		case strings.IndexByte(";&|\n", c) >= 0:
			endCommand()
		case c == '(':
			endWord()
			outer = append(outer, f)
			f = shellFrame{by: c}
		case c == ')' && (f.by == '(' || f.by == '$'):
			leave()
		case c == ')':
			endCommand()
		case c == '<' || c == '>':
			if _, err := strconv.Atoi(string(f.text)); err == nil {
				f.text, f.open = nil, false
			}
			endWord()
			if f.arg = c; c == next {
				f.arg = '>' // a here-document holds no file name
			}
			for i+1 < len(line) && strings.IndexByte("<>&|", line[i+1]) >= 0 {
				i++
			}
		default:
			put(c)
		}
	}
	for len(outer) > 0 {
		leave()
	}
	endCommand()
	return out
}

// startScan looks for commands that start a file with a name that hides it.
type startScan struct {
	windows     bool
	init, asset bool
}

// startsHidden says whether a command line starts node with "init", or a runtime
// with a font or an image. It finds direct commands and the usual wrappers only.
func startsHidden(line string) (init, asset bool) {
	init, asset = initCommand.MatchString(line), assetCommand.MatchString(line)
	t := startScan{init: init, asset: asset}
	const nested = 3
	t.read(line, nested)
	if strings.ContainsAny(line, "\\^'`$") {
		t.windows = true
		t.read(line, nested)
	}
	return t.init, t.asset
}

func (t *startScan) read(line string, nested int) {
	if nested < 0 || t.init && t.asset {
		return
	}
	printed := ""
	for _, command := range simpleCommands(line, t.windows) {
		var args []string
		input := printed
		printed = ""
		for _, w := range command {
			switch w.redirect {
			case '<':
				input = w.text
			case 0:
				args = append(args, w.text)
			}
		}
		if len(args) > 1 && slices.Contains([]string{"cat", "type"}, program(args[0])) {
			printed = args[len(args)-1]
		}
		t.command(args, input, nested)
	}
}

var (
	assignment  = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9]*\+?=`)
	amount      = regexp.MustCompile(`^[0-9.]+[a-z%]?$`)
	windowsFlag = regexp.MustCompile(`^/[A-Za-z]$`)
	pythonName  = regexp.MustCompile(`^(?:pythonw?|pypy)[0-9.]*$`)
	assetName   = regexp.MustCompile(`(?i)\.(?:woff2?|[to]tf|ttc|eot|png|jpe?g|ico|gif|webp|avif|svg|bmp|pdf|mp[34]|wav|ogg|webm|mov)$`)
)

// program is the plain name of the program in a word.
func program(s string) string {
	// npm names the running node in these two.
	if name := strings.Trim(s, "${}%"); name != s && (name == "NODE" || strings.HasPrefix(name, "npm_node_execpath")) {
		return "node"
	}
	s = strings.ToLower(path.Base(strings.ReplaceAll(s, `\`, "/")))
	s, _, _ = strings.Cut(s, "@")
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		s = strings.TrimSuffix(s, ext)
	}
	return s
}

// launchers start the command in their arguments. The words are those that can
// stand before it, beside options, their values and numbers.
var launchers = map[string][]string{
	"exec": nil, "command": nil, "builtin": nil, "env": nil, "time": nil, "nohup": nil, "nice": nil, "setsid": nil, "stdbuf": nil,
	"timeout": nil, "sudo": nil, "doas": nil, "xvfb-run": nil, "winpty": nil, "call": nil, "start": nil,
	"xargs": nil, "corepack": nil, "volta": {"run"}, "cross-env": nil, "dotenv": nil, "dotenvx": {"run"}, "npx": nil, "bunx": nil, "npm": {"exec", "x"},
	"pnpm": {"exec", "dlx"}, "pnpx": nil, "yarn": {"exec", "run", "dlx"}, "yarnpkg": {"exec", "run", "dlx"},
}

var shellWords = []string{"{", "}", "!", "if", "then", "else", "elif", "while", "until", "do"}

func (t *startScan) command(args []string, input string, nested int) {
	if nested < 0 {
		return
	}
	for len(args) > 0 {
		if assignment.MatchString(args[0]) || slices.Contains(shellWords, args[0]) {
			t.variable(args[0], nested)
			args = args[1:]
			continue
		}
		words, ok := launchers[program(args[0])]
		if !ok {
			break
		}
		at := 1
		for ; at < len(args); at++ {
			a, before := args[at], args[at-1]
			if starter(a) {
				break
			}
			t.variable(a, nested)
			value := at > 1 && strings.HasPrefix(before, "-") && !strings.Contains(before, "=")
			if at > 1 && slices.Contains([]string{"-S", "--split-string", "-c", "--call"}, before) {
				t.read(a, nested-1)
			}
			if !value && !strings.HasPrefix(a, "-") && !assignment.MatchString(a) && !amount.MatchString(a) &&
				!windowsFlag.MatchString(a) && !slices.Contains(words, a) {
				if strings.ContainsAny(a, " \t") {
					t.read(a, nested-1)
				}
				return
			}
		}
		args = args[at:]
	}
	if len(args) == 0 {
		return
	}
	rest := args[1:]
	switch name := program(args[0]); {
	case name == "eval" || name == "cross-env-shell":
		t.read(strings.Join(rest, " "), nested-1)
	case name == "concurrently" || name == "conc" || name == "start-server-and-test":
		for _, a := range rest {
			t.read(a, nested-1)
		}
	case name == "cmd":
		for i, a := range rest {
			if len(a) > 1 && a[0] == '/' && strings.ContainsRune("cCkKrR", rune(a[1])) {
				t.read(a[2:]+" "+strings.Join(rest[i+1:], " "), nested-1)
				return
			}
		}
	case name == "powershell" || name == "pwsh":
		for i, a := range rest {
			switch a = strings.ToLower(a); {
			case strings.HasPrefix(a, "-c"):
				t.read(strings.Join(rest[i+1:], " "), nested-1)
				return
			case strings.HasPrefix(a, "-f") && i+1 < len(rest):
				t.file(rest[i+1])
				return
			}
		}
	case shells[name]:
		t.shell(rest, input, nested)
	case name == "." || name == "source" || interpreters[name] || pythonName.MatchString(name):
		if len(rest) > 0 {
			input = rest[0]
		}
		t.file(input)
	case runtimes[name] != nil:
		t.runtime(name, rest, input, nested)
	}
}

// variable looks at the settings in an assignment that make a program load a file.
func (t *startScan) variable(word string, nested int) {
	name, value, _ := strings.Cut(word, "=")
	switch strings.TrimSuffix(name, "+") {
	case "NODE_OPTIONS":
		t.runtime("node", strings.Fields(value), "", nested)
	case "BUN_OPTIONS":
		t.runtime("bun", strings.Fields(value), "", nested)
	case "BASH_ENV", "ENV", "PYTHONSTARTUP", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES":
		t.file(value)
	}
}

var (
	shells       = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true}
	interpreters = map[string]bool{"py": true, "perl": true, "ruby": true, "php": true, "lua": true}
)

func starter(s string) bool {
	name := program(s)
	_, launcher := launchers[name]
	return launcher || shells[name] || runtimes[name] != nil || interpreters[name] || pythonName.MatchString(name) ||
		slices.Contains([]string{"eval", "cross-env-shell", "concurrently", "conc", "start-server-and-test", "cmd", "powershell", "pwsh"}, name)
}

func (t *startScan) shell(rest []string, input string, nested int) {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--rcfile" || a == "--init-file":
			if i++; i < len(rest) {
				t.file(rest[i])
			}
		case a == "-o" || a == "+o" || a == "-O" || a == "+O":
			i++
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "c"):
			if i+1 < len(rest) {
				t.read(rest[i+1], nested-1)
				// VS Code and others join the words of a task without quotes.
				t.read(strings.Join(rest[i+1:], " "), nested-1)
			}
			return
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
		default:
			t.file(a)
			return
		}
	}
	t.file(input)
}

// runtimeWords describes how a runtime finds its entry point.
type runtimeWords struct {
	// loads are options whose value is run too.
	loads []string
	// values are other options that take the next word.
	values []string
	// code are options after which no file is run.
	code []string
	// before are words that can stand before the entry point.
	before []string
	// node: an extensionless "init" is a file or folder for it.
	node bool
}

var (
	nodeLoads  = []string{"-r", "--require", "--import", "--loader", "--experimental-loader"}
	nodeCode   = []string{"-e", "--eval", "-p", "--print", "-pe", "-h", "--help", "-v", "--version", "--run"}
	nodeValues = []string{"-C", "--conditions", "--allow-fs-read", "--allow-fs-write", "--build-snapshot-config", "--cpu-prof-dir",
		"--cpu-prof-interval", "--cpu-prof-name", "--diagnostic-dir", "--disable-proto", "--disable-warning", "--dns-result-order",
		"--env-file", "--env-file-if-exists", "--experimental-config-file", "--experimental-package-map",
		"--experimental-sea-config", "--experimental-test-isolation", "--test-isolation", "--experimental-test-tag-filter",
		"--heap-prof-dir", "--heap-prof-interval", "--heap-prof-name", "--heapsnapshot-near-heap-limit", "--heapsnapshot-signal",
		"--icu-data-dir", "--input-type", "--inspect-port", "--inspect-publish-uid", "--localstorage-file", "--max-http-header-size",
		"--max-old-space-size-percentage", "--network-family-autoselection-attempt-timeout", "--openssl-config", "--redirect-warnings",
		"--report-directory", "--report-dir", "--report-filename", "--report-signal", "--secure-heap", "--secure-heap-min",
		"--snapshot-blob", "--test-concurrency", "--test-coverage-branches", "--test-coverage-exclude", "--test-coverage-functions",
		"--test-coverage-include", "--test-coverage-lines", "--test-global-setup", "--test-name-pattern", "--test-random-seed",
		"--test-reporter", "--test-reporter-destination", "--test-rerun-failures", "--test-shard", "--test-skip-pattern",
		"--test-timeout", "--title", "--tls-cipher-list", "--tls-keylog", "--trace-event-categories", "--trace-event-file-pattern",
		"--trace-require-module", "--unhandled-rejections", "--use-largepages", "--v8-pool-size", "--watch-kill-signal", "--watch-path"}
	tsValues = append([]string{"-P", "--project", "--tsconfig", "-O", "--compiler-options", "-D", "--ignore-diagnostics", "-I", "--ignore", "--cwd"}, nodeValues...)

	nodeWords = &runtimeWords{loads: nodeLoads, values: nodeValues, code: nodeCode, before: []string{"inspect"}, node: true}
	tsWords   = &runtimeWords{loads: nodeLoads, values: tsValues, code: nodeCode, before: []string{"watch"}, node: true}
	runtimes  = map[string]*runtimeWords{
		"node": nodeWords, "nodejs": nodeWords, "babel-node": nodeWords, "node-dev": nodeWords,
		"tsx": tsWords, "ts-node": tsWords, "ts-node-esm": tsWords, "ts-node-dev": tsWords, "tsnd": tsWords,
		"nodemon": {loads: nodeLoads, node: true,
			values: []string{"-w", "--watch", "-e", "--ext", "-i", "--ignore", "-d", "--delay", "--config", "-s", "--signal", "--cwd", "-C"}},
		"bun": {loads: []string{"-r", "--preload", "--require", "--import"}, code: []string{"-e", "--eval", "-p", "--print"}, before: []string{"run"},
			values: []string{"--elide-lines", "--aot-program-file", "-F", "--filter", "--shell", "--watch-kill-signal", "--cpu-prof-name",
				"--cpu-prof-dir", "--cpu-prof-interval", "--heap-prof-name", "--heap-prof-dir", "--heap-prof-interval", "--install", "--port",
				"--conditions", "--fetch-preconnect", "--max-http-header-size", "--dns-result-order", "--redirect-warnings", "--disable-warning",
				"--title", "--unhandled-rejections", "--console-depth", "--user-agent", "--cron-title", "--cron-period", "--main-fields",
				"--extension-order", "--tsconfig-override", "-d", "--define", "--drop", "--feature", "-l", "--loader", "--jsx-factory",
				"--jsx-fragment", "--jsx-import-source", "--jsx-runtime", "--env-file", "--cwd", "-c", "--config"}},
		"deno": {loads: []string{"--preload", "--require", "--import"}, before: []string{"run", "serve", "test", "bench", "watch"},
			values: []string{"--cert", "--conditions", "--ext", "--import-map", "--inspect-publish-uid", "--location", "--min-dep-age",
				"--node-modules-linker", "--seed", "-c", "--config", "-L", "--log-level", "--host", "--port"}},
	}
)

func (t *startScan) runtime(name string, rest []string, input string, nested int) {
	r := runtimes[name]
	before := false
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "--" {
			if i+1 < len(rest) {
				t.entry(r, rest[i+1])
			}
			return
		}
		if len(a) < 2 || a[0] != '-' {
			if a != "-" && !before && slices.Contains(r.before, a) {
				before = true
				if r.node && i+1 == len(rest) {
					t.entry(r, a)
				}
				continue
			}
			switch {
			case a == "-":
				continue
			case name == "bun" && !before && (a == "x" || a == "exec"):
				t.command(append([]string{"bunx"}, rest[i+1:]...), "", nested-1)
			case name == "bun" && before && starter(a):
				t.command(rest[i:], "", nested-1)
			default:
				t.entry(r, a)
			}
			return
		}
		option, value, has := strings.Cut(a, "=")
		take := func() string {
			if !has && i+1 < len(rest) {
				i++
				value = rest[i]
			}
			return value
		}
		switch {
		case name == "nodemon" && (option == "-x" || option == "--exec"):
			t.read(take()+" "+strings.Join(rest[min(i+1, len(rest)):], " "), nested-1)
			return
		case slices.Contains(r.code, option):
			return
		case slices.Contains(r.loads, option):
			if v := take(); strings.ContainsAny(v, `/\`) {
				t.entry(r, v)
			} else {
				t.file(v)
			}
		case slices.Contains(r.values, option):
			take()
		}
	}
	if input != "" {
		t.entry(r, input)
	}
}

func (t *startScan) entry(r *runtimeWords, name string) {
	t.file(name)
	t.init = t.init || r.node && t.clean(name) == "init"
}

func (t *startScan) file(name string) {
	plain, _, _ := strings.Cut(name, "?") // an imported address can have a query
	t.asset = t.asset || name != "" && (assetName.MatchString(t.clean(name)) || assetName.MatchString(t.clean(plain)))
}

// clean is a path as the runtime opens it, from the folder of the project.
func (t *startScan) clean(name string) string {
	if t.windows {
		name = strings.TrimRight(strings.ReplaceAll(name, `\`, "/"), " .")
	}
	name = strings.TrimPrefix(name, "file://")
	for _, here := range []string{"$PWD/", "${PWD}/", "$INIT_CWD/", "${INIT_CWD}/", "%CD%/", "%INIT_CWD%/"} {
		name = strings.TrimPrefix(name, here)
	}
	return path.Clean(name)
}
