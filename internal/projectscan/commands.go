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

// simpleCommand has the words of one command. piped: it reads what the one before
// it prints.
type simpleCommand struct {
	words []word
	piped bool
}

type shellFrame struct {
	command        []word
	text           []byte
	open, piped    bool
	quote, by, arg byte
}

// simpleCommands splits a line at the operators of sh, or of cmd on Windows. It
// expands nothing. What a substitution in a word prints is unknown and left out.
func simpleCommands(line string, windows bool) (out []simpleCommand) {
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
			out = append(out, simpleCommand{f.command, f.piped})
			f.command, f.piped = nil, false
		}
	}
	leave := func() {
		endCommand()
		by := f.by
		f, outer = outer[len(outer)-1], outer[:len(outer)-1]
		if by != '(' {
			f.open = true
		} else if len(f.command) == 1 || len(f.command) > 1 && (f.command[0].text == "function" || f.command[0].text == "case") {
			f.command = nil // the name of a function or a pattern, and commands follow
		}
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
		case !windows && (c == '`' || next == '(' && (c == '$' || f.quote == 0 && (c == '<' || c == '>'))):
			outer = append(outer, f)
			if f = (shellFrame{by: '$'}); c == '`' {
				f.by = c
			} else {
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
			empty := len(f.command) == 0 && !f.open
			endCommand()
			if c == '|' {
				f.piped = next != '|'
			} else if c != '\n' || !empty {
				f.piped = false
			}
			if c == next || c == '|' && next == '&' {
				i++
			}
		case c == '(':
			endWord()
			outer = append(outer, f)
			f = shellFrame{by: c, piped: f.piped}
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
	windows bool
	// Node starts "init", a runtime starts a font or an image, or Node starts the
	// folder of the project, for which package.json names the file. opens: the
	// command is the path of such a file.
	init, asset, folder, opens bool
	foreign                    bool // a runtime starts a file with an ending that no script has
}

// startsHidden looks for these in a command line. It finds direct commands and
// the usual wrappers only.
func startsHidden(line string) startScan {
	var t startScan
	const nested = 3
	t.read(line, nested)
	if strings.ContainsAny(line, "\\^'`$") {
		t.windows = true
		t.read(line, nested)
	}
	return t
}

func (t *startScan) read(line string, nested int) {
	if nested < 0 || t.init && t.asset {
		return
	}
	// Hidden files that an earlier command could print into a later one.
	var printed []string
	for _, command := range simpleCommands(line, t.windows) {
		var args []string
		words := command.words
		for len(words) > 0 && slices.Contains(shellWords, words[0].text) {
			words = words[1:]
		}
		if len(words) == 0 {
			continue
		}
		if !command.piped {
			printed = nil
		}
		input := printed
		for _, w := range words {
			switch w.redirect {
			case '<':
				input = []string{w.text}
			case 0:
				args = append(args, w.text)
			}
		}
		if len(args) > 0 && printers[program(args[0])] && !(program(args[0]) == "sed" && slices.ContainsFunc(args, inPlace)) {
			printed = t.hidden(append(args[1:], input...))
			continue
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

// packageRunners get the name of a package with -p, which can be node itself.
var packageRunners = []string{"npx", "npm", "pnpx", "pnpm", "bunx", "yarn", "yarnpkg"}

// takesNext follows joined letters too, such as -Eu. The first one with a value
// takes the rest of the word, or the next word at the end.
func takesNext(options []string, option string) bool {
	if strings.HasPrefix(option, "--") {
		return slices.Contains(options, option)
	}
	for i := 1; i < len(option); i++ {
		if slices.Contains(options, "-"+option[i:i+1]) {
			// The text after -S is a command, which is read where it stands alone.
			return i == len(option)-1 && (i == 1 || option[i] != 'S')
		}
	}
	return false
}

// launcherValues are the options that take the next word, where sch knows them.
var launcherValues = map[string][]string{
	"env":     {"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-a", "--argv0"},
	"timeout": {"-s", "--signal", "-k", "--kill-after"},
	"nice":    {"-n", "--adjustment"},
	"exec":    {"-a"},
	"sudo": {"-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from", "-D", "--chdir", "-h", "--host", "-r", "--role",
		"-t", "--type", "-T", "--command-timeout", "-U", "--other-user", "-R", "--chroot"},
}

var shellWords = []string{"{", "}", "!", "if", "then", "else", "elif", "while", "until", "do"}

// hidden keeps one name of each kind that matters, whatever the length of a line.
func (t *startScan) hidden(names []string) (out []string) {
	var init, asset bool
	for _, name := range names {
		clean := t.clean(name)
		if !asset && assetName.MatchString(clean) || !init && clean == "init" {
			asset, init = asset || clean != "init", init || clean == "init"
			out = append(out, name)
		}
	}
	return out
}

var (
	printers = map[string]bool{"cat": true, "type": true, "tail": true, "head": true, "tac": true, "sed": true, "more": true,
		"grep": true, "awk": true, "cut": true, "sort": true, "base64": true}
	setters = map[string]bool{"export": true, "declare": true, "typeset": true, "readonly": true, "set": true}
)

// inPlace is the option with which sed prints nothing.
func inPlace(a string) bool { return strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--in-place") }

func (t *startScan) command(args []string, input []string, nested int) {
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
		at, unsure := 1, false
		for ; at < len(args); at++ {
			a, before := args[at], args[at-1]
			if starter(a) && !(at > 1 && (before == "-p" || before == "--package") && slices.Contains(packageRunners, program(args[0]))) {
				break
			}
			t.variable(a, nested)
			value := at > 1 && strings.HasPrefix(before, "-") && !strings.Contains(before, "=") && !strings.HasPrefix(a, "-")
			if options, ok := launcherValues[program(args[0])]; ok {
				value = value && takesNext(options, before)
			} else {
				// The word after an option is its value or already the program.
				unsure = unsure || value && !amount.MatchString(a)
			}
			if at > 1 && slices.Contains([]string{"-S", "--split-string", "-c", "--call"}, before) {
				t.read(a, nested-1)
			}
			if !value && !strings.HasPrefix(a, "-") && !assignment.MatchString(a) && !amount.MatchString(a) &&
				!windowsFlag.MatchString(a) && !slices.Contains(words, a) {
				if strings.ContainsAny(a, " \t") {
					t.read(a, nested-1)
				} else if !unsure && program(args[0]) != "start" { // start opens an image in its viewer
					t.direct(a)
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
		t.powershell(name, rest, nested)
	case setters[name]:
		for _, a := range append(rest, strings.Join(rest, " ")) {
			t.variable(a, nested)
		}
	case shells[name]:
		t.shell(rest, input, nested)
	case (name == "." || name == "source") && len(rest) > 0:
		t.file(rest[0])
	case pythonName.MatchString(name):
		t.interpreter(interpreters["python"], rest, input)
	case interpreters[name] != nil:
		t.interpreter(interpreters[name], rest, input)
	case runtimes[name] != nil:
		t.runtime(name, rest, input, nested)
	default:
		t.direct(args[0])
	}
}

// direct is a program that a command names by its path. On Windows that opens an
// image in its viewer.
func (t *startScan) direct(name string) {
	if !t.windows && strings.Contains(name, "/") && !strings.Contains(name, "://") {
		t.opens = t.opens || assetName.MatchString(t.clean(name))
	}
}

// powershell follows the rule that the first word without a dash is a script, or
// a command for the older powershell.exe. Names of options can be shortened.
func (t *startScan) powershell(name string, rest []string, nested int) {
	short := func(a, option string, least int) bool { return len(a) >= least && strings.HasPrefix(option, a) }
	for i := 0; i < len(rest); i++ {
		a := strings.ToLower(rest[i])
		after := rest[i+1:]
		switch {
		case short(a, "-command", 2):
			t.read(strings.Join(after, " "), nested-1)
			return
		case short(a, "-file", 2):
			if len(after) > 0 {
				t.file(after[0])
			}
			return
		case short(a, "-encodedcommand", 2) && a != "-ex" && a != "-ep", a == "-ec":
			return
		case short(a, "-executionpolicy", 3), a == "-ep", short(a, "-windowstyle", 2), short(a, "-workingdirectory", 3), a == "-wd",
			short(a, "-inputformat", 3), short(a, "-outputformat", 2), short(a, "-configurationname", 4), short(a, "-settingsfile", 3),
			short(a, "-psconsolefile", 2), short(a, "-version", 2) && name == "powershell":
			i++
		case strings.HasPrefix(a, "-"):
		case name == "powershell":
			t.read(strings.Join(rest[i:], " "), nested-1)
			return
		default:
			t.file(rest[i])
			return
		}
	}
}

// scriptOptions describes the single letters that an interpreter takes.
type scriptOptions struct {
	// code: no file is run. value: the next word belongs to it, if nothing follows
	// the letter. joined: the rest of the word belongs to it. file: the script.
	code, value, joined, file string
}

var interpreters = map[string]*scriptOptions{
	"python": {code: "cm", value: "WX"}, "py": {code: "cm", value: "WX"},
	"perl": {code: "eE", value: "I", joined: "MmiDCF0lx"}, "ruby": {code: "e", value: "rIC", joined: "iKWTFEx0"},
	"php": {code: "r", value: "dctSz", file: "f"}, "lua": {value: "el"},
}

func (t *startScan) interpreter(o *scriptOptions, rest, input []string) {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "-" {
			break
		}
		if a == "--" {
			rest, i = rest[i:], 0
			if len(rest) > 1 {
				t.file(rest[1])
			}
			return
		}
		if len(a) < 2 || a[0] != '-' {
			t.file(a)
			return
		}
		if a[1] == '-' {
			continue
		}
	letters:
		for n := 1; n < len(a); n++ {
			switch c, last := a[n], n+1 == len(a); {
			case strings.IndexByte(o.code, c) >= 0:
				return
			case strings.IndexByte(o.file, c) >= 0:
				if last && i+1 < len(rest) {
					t.file(rest[i+1])
				}
				t.file(a[n+1:])
				return
			case strings.IndexByte(o.value, c) >= 0:
				if c == 'e' {
					input = nil // a program text, and a script can still follow
				}
				if last {
					i++
				}
				break letters
			case strings.IndexByte(o.joined, c) >= 0:
				break letters
			}
		}
	}
	t.files(input)
}

// variable looks at the settings in an assignment that make a program load a file.
func (t *startScan) variable(word string, nested int) {
	name, value, _ := strings.Cut(word, "=")
	switch strings.TrimSuffix(name, "+") {
	case "NODE_OPTIONS":
		t.runtime("node", strings.Fields(value), nil, nested)
	case "BUN_OPTIONS":
		t.runtime("bun", strings.Fields(value), nil, nested)
	case "BASH_ENV", "ENV", "PYTHONSTARTUP", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES":
		t.file(value)
	}
}

var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true}

func starter(s string) bool {
	name := program(s)
	_, launcher := launchers[name]
	return launcher || shells[name] || runtimes[name] != nil || interpreters[name] != nil || pythonName.MatchString(name) ||
		slices.Contains([]string{"eval", "cross-env-shell", "concurrently", "conc", "start-server-and-test", "cmd", "powershell", "pwsh"}, name)
}

var (
	shellLetters = regexp.MustCompile(`^[-+][abcefhiklmnoprstuvxBCDEHOPT]+$`)
	// Bash takes its long options with one dash too.
	bashWord = regexp.MustCompile(`^--?(?:login|posix|noprofile|norc|noediting|restricted|verbose|debugger)$`)
)

func (t *startScan) shell(rest, input []string, nested int) {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if bashWord.MatchString(a) {
			continue
		}
		if shellLetters.MatchString(a) && strings.ContainsAny(a, "oO") {
			i++ // the name of a setting
		}
		switch {
		case a == "-": // the same as two dashes
		case slices.Contains([]string{"--rcfile", "--init-file", "-rcfile", "-init-file"}, a):
			if i++; i < len(rest) {
				t.file(rest[i])
			}
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "c"):
			if i+1 < len(rest) {
				t.read(rest[i+1], nested-1)
			}
			if i+2 < len(rest) {
				// VS Code and others join the words of a task without quotes.
				t.read(strings.Join(rest[i+1:], " "), nested-1)
			}
			return
		case shellLetters.MatchString(a) && a[0] == '-' && strings.Contains(a, "s"):
			t.files(input)
			return
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
		default:
			t.file(a)
			return
		}
	}
	t.files(input)
}

// runtimeWords describes how a runtime finds its entry point.
type runtimeWords struct {
	// loads are options whose value is run too.
	loads []string
	// values are other options that take the next word.
	values []string
	// code are options with a program text, after which no file is run.
	code []string
	// stop are options that start something else or nothing.
	stop []string
	// before are words that can stand before the entry point.
	before []string
	// node: an extensionless "init" is a file or folder for it.
	node bool
}

var (
	nodeLoads  = []string{"-r", "--require", "--import", "--loader", "--experimental-loader"}
	nodeCode   = []string{"-e", "--eval", "-p", "--print", "-pe"}
	nodeStop   = []string{"-h", "--help", "-v", "--version", "--run"}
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
	tsValues = append([]string{"-P", "--project", "--tsconfig", "-O", "--compiler-options", "-D", "--ignore-diagnostics", "-I", "--ignore", "--cwd",
		"--include", "--exclude"}, nodeValues...)
	devValues = append([]string{"--watch", "--ignore-watch", "--exec-map", "--interval", "--debounce"}, tsValues...)

	nodeWords = &runtimeWords{loads: nodeLoads, values: nodeValues, code: nodeCode, stop: nodeStop, before: []string{"inspect"}, node: true}
	tsWords   = &runtimeWords{loads: nodeLoads, values: tsValues, code: nodeCode, stop: nodeStop, before: []string{"watch"}, node: true}
	devWords  = &runtimeWords{loads: nodeLoads, values: devValues, code: nodeCode, stop: nodeStop, node: true}
	runtimes  = map[string]*runtimeWords{
		"node": nodeWords, "nodejs": nodeWords, "babel-node": nodeWords, "node-dev": nodeWords,
		"tsx": tsWords, "ts-node": tsWords, "ts-node-esm": tsWords, "ts-node-dev": devWords, "tsnd": devWords,
		"nodemon": {loads: nodeLoads, node: true,
			values: []string{"-w", "--watch", "-e", "--ext", "-i", "--ignore", "-d", "--delay", "--config", "-s", "--signal", "--cwd"}},
		"bun": {loads: []string{"-r", "--preload", "--require", "--import"}, code: []string{"-e", "--eval", "-p", "--print"}, before: []string{"run"},
			values: []string{"--elide-lines", "--aot-program-file", "-F", "--filter", "--shell", "--watch-kill-signal", "--cpu-prof-name",
				"--cpu-prof-dir", "--cpu-prof-interval", "--heap-prof-name", "--heap-prof-dir", "--heap-prof-interval", "--install", "--port",
				"--conditions", "--fetch-preconnect", "--max-http-header-size", "--dns-result-order", "--redirect-warnings", "--disable-warning",
				"--title", "--unhandled-rejections", "--console-depth", "--user-agent", "--cron-title", "--cron-period", "--main-fields",
				"--extension-order", "--tsconfig-override", "-d", "--define", "--drop", "--feature", "-l", "--loader", "--jsx-factory",
				"--jsx-fragment", "--jsx-import-source", "--jsx-runtime", "--env-file", "--cwd", "-c", "--config"}},
		"deno": {loads: []string{"--preload", "--require", "--import"}, before: []string{"run", "serve", "test", "bench", "watch"},
			values: []string{"--cert", "--conditions", "--ext", "--import-map", "--inspect-publish-uid", "--location", "--min-dep-age",
				"--node-modules-linker", "--seed", "-c", "--config", "-L", "--log-level", "--host", "--port", "--lock"}},
	}
)

func (t *startScan) runtime(name string, rest, input []string, nested int) {
	r := runtimes[name]
	before, done := false, false
	run := "" // the program that nodemon starts
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "--" {
			if i+1 < len(rest) && !done {
				t.entry(r, rest[i+1])
			}
			return
		}
		if len(a) < 2 || a[0] != '-' {
			if done {
				return
			}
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
			case run != "":
				t.read(run+" "+strings.Join(rest[i:], " "), nested-1)
			case name == "bun" && !before && (a == "x" || a == "exec"):
				t.command(append([]string{"bunx"}, rest[i+1:]...), nil, nested-1)
			case name == "bun" && before && starter(a):
				t.command(rest[i:], nil, nested-1)
			case name == "deno" && !before && a == "eval":
				t.code(strings.Join(rest[i+1:], " "), nested)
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
			run = take()
		case slices.Contains(r.stop, option):
			return
		case slices.Contains(r.code, option):
			t.code(take(), nested)
			done = true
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
	if run != "" {
		t.read(run, nested-1)
	} else if !done {
		for _, name := range input {
			t.entry(r, name)
		}
	}
}

// loadedFile finds the modules that a program text loads by a fixed name.
var loadedFile = regexp.MustCompile("\\b(?:(?:require|import)\\s*\\(?|(?:import|export)\\b[^;\"'`]*\\bfrom)\\s*[\"'`]([^\"'`]+)[\"'`]")

// startedCommand finds the commands that it starts by a fixed text.
var startedCommand = regexp.MustCompile("\\bexec(?:Sync)?\\s*\\(\\s*(?:\"([^\"]+)\"|'([^']+)'|`([^`]+)`)")

func (t *startScan) code(text string, nested int) {
	for _, m := range loadedFile.FindAllStringSubmatch(text, -1) {
		t.file(m[1])
		t.init = t.init || strings.HasPrefix(m[1], ".") && t.clean(m[1]) == "init"
	}
	for _, m := range startedCommand.FindAllStringSubmatch(text, -1) {
		t.read(m[1]+m[2]+m[3], nested-1)
	}
}

func (t *startScan) entry(r *runtimeWords, name string) {
	t.file(name)
	t.init = t.init || r.node && t.clean(name) == "init"
	t.foreign = t.foreign || foreignName(name)
	t.folder = t.folder || t.clean(name) == "."
}

func (t *startScan) files(names []string) {
	for _, name := range names {
		t.file(name)
	}
}

func (t *startScan) file(name string) {
	plain, _, _ := strings.Cut(name, "?") // an imported address can have a query
	t.asset = t.asset || name != "" && (assetName.MatchString(t.clean(name)) || assetName.MatchString(t.clean(plain)))
}

var (
	foreignExt = regexp.MustCompile(`^\.(?:[a-z]{2,5}|[a-z]+[0-9]?)$`)
	scriptExt  = []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".es6", ".es", ".json", ".node", ".wasm", ".coffee", ".ls",
		".min", ".bin", ".html", ".sh"}
)

// foreignName tells a file whose ending no runtime knows. Bun and Deno also take
// the name of a script, which can hold a dot, so a path is needed there.
func foreignName(name string) bool {
	ext := path.Ext(fold(name))
	return foreignExt.MatchString(ext) && !slices.Contains(scriptExt, ext) && !strings.ContainsAny(name, "$%*:") &&
		(strings.HasPrefix(name, ".") || strings.ContainsAny(name, `/\`))
}

// clean is a path as the runtime opens it, from the folder of the project.
func (t *startScan) clean(name string) string {
	if t.windows {
		name = strings.TrimRight(strings.ReplaceAll(name, `\`, "/"), " .")
	}
	name = strings.TrimPrefix(name, "file://")
	for _, here := range []string{"$PWD", "${PWD}", "$INIT_CWD", "${INIT_CWD}", "%CD%", "%INIT_CWD%"} {
		if rest, ok := strings.CutPrefix(name, here); ok && (rest == "" || rest[0] == '/') {
			name = "." + rest
		}
	}
	return path.Clean(name)
}
