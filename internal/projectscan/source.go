//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"io"
	"iter"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// With --extended the scan also looks into ordinary source files of the working
// tree, for a few forms that hardly any project has. It follows published
// attacks on source repositories and does not try to judge what the code does.
// MEASURED on 284 public projects: see "What the source check looks for" in
// docs/v3/project-review.md.
const (
	maxSource      = 16 << 20
	maxSourceTotal = 1 << 30
	hiddenRun      = 32 // invisible characters in a row; a test of text functions had 8
	wideRun        = 200
	longLine       = 3000 // in a configuration file that people write by hand
)

func sourceText(name string) bool {
	base := matchBase(name)
	switch path.Ext(base) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".astro", ".py", ".pyw", ".pth", ".rb", ".php",
		".go", ".rs", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".lua", ".pl", ".yml", ".yaml", ".properties":
		return true
	case "":
		return true
	}
	return strings.HasPrefix(base, ".env") || agentText(name) || base == "uv.toml" || base == "pyproject.toml" || requirements(base)
}

// A model of PyTorch also ends in .pth. One line of an import is never so long.
const maxPth = 1 << 20

// agentText tells a text that an AI agent takes as instructions.
func agentText(name string) bool {
	base := matchBase(name)
	switch base {
	case "skill.md", "agents.md", "claude.md", "gemini.md", "copilot-instructions.md", "readme.md", ".cursorrules", ".windsurfrules", ".clinerules":
		return true
	}
	dir := "/" + fold(path.Dir(name)) + "/"
	return path.Ext(base) == ".mdc" || path.Ext(base) == ".md" && (strings.Contains(dir, "/.claude/") || strings.Contains(dir, "/.github/instructions/"))
}

func (s *scanner) readSource(name string, file *os.File) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	size, ext := info.Size(), path.Ext(matchBase(name))
	s.sourceBytes += size
	if s.sourceBytes > maxSourceTotal {
		if !s.sourceOver {
			s.sourceOver = true
			s.unread(name, "Too much source code for one scan. Scan the folders of this project one by one.")
		}
		return
	}
	head := make([]byte, min(size, 512))
	if _, err = io.ReadFull(file, head); err != nil {
		s.unread(name, "Read failed, or the file changed.")
		return
	}
	// Node, Python and some shells run a text that holds a zero byte, so only the
	// place of a file can tell that it is a program or a model.
	if bytes.IndexByte(head, 0) >= 0 && (ext == "" && !bytes.HasPrefix(head, []byte("#!")) || ext == ".pth" && size > maxPth) {
		return
	}
	if size > maxSource {
		s.unread(name, "Source file exceeds the scan limit.")
		return
	}
	rest, err := io.ReadAll(io.LimitReader(file, size-int64(len(head))+1))
	if err != nil || int64(len(head)+len(rest)) != size {
		s.unread(name, "Read failed, or the file changed.")
		return
	}
	s.SourceFiles++
	s.sourceRules(name, plainText(append(head, rest...)))
}

// plainText removes a byte order mark and turns UTF-16, which pip and
// PowerShell read, into UTF-8.
func plainText(data []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	}
	units := make([]uint16, 0, len(data)/2)
	for at := 2; at+1 < len(data); at += 2 {
		units = append(units, order.Uint16(data[at:]))
	}
	return []byte(string(utf16.Decode(units)))
}

var (
	loaderName = regexp.MustCompile(`\bglobal(?:This)?\s*(?:\[\s*['"\x60][^'"\x60]{1,12}['"\x60]\s*\]|\.[A-Za-z_$][\w$]?)\s*=\s*\(?\s*(?:require|module)\b\s*\)?\s*(?:[;,}&|\r\n]|$)|(?:^|[^\w$])_\$_[0-9a-f]{4}\b`)
	mangled    = regexp.MustCompile(`\b_0x[a-f0-9]{4,6}\b`)
	dynamic    = regexp.MustCompile(`(?:^|[^.\w])eval\s*\(|\bnew\s+Function\s*\(|\brunIn(?:This|New)?Context\s*\(`)
	decodedJS  = regexp.MustCompile(`(?:(?:^|[^.\w])eval|\b(?:globalThis|global|window|self)\.eval|\(\s*0\s*,\s*eval\s*\)|\bFunction|\brunIn(?:This|New)?Context)\s*\(\s*(?:['"][\w, $]*['"]\s*,\s*)*(?:\w+\s*\(\s*)?(?:atob\s*\(|Buffer\.from\s*\(|(?:require\s*\(\s*['"](?:node:)?zlib['"]\s*\)|zlib)\.)`)
	// The answer of a server as a program: new Function("require", text)(require).
	// With "exports" it is how tests and bundlers load a module.
	givenJS   = regexp.MustCompile(`\bFunction(?:\s*\.\s*constructor)?\s*\)?\s*\(\s*['"]require['"]\s*,\s*(?:['"](?:module|process|global|globalThis|Buffer|console|__dirname|__filename)['"]\s*,\s*)*[A-Za-z_$(]`)
	decodedPy = regexp.MustCompile(`(?:^|[^.\w])(?:exec|eval)\s*\(\s*(?:(?:compile|str|bytes|bytearray)\s*\(\s*)*(?:__import__\s*\(|(?:zlib|marshal|base64|codecs|lzma|bz2|gzip)\.|bytes\.fromhex|['"]{2}\.join\s*\(\s*(?:map\s*\(\s*chr|chr\s*\()|(?:\w+\.)?(?:\w*b(?:16|32|64|85)decode|a85decode|decompress|unhexlify)\s*\(|\(\s*\w+\s*\)\s*\(\s*b?['"])`)
	// A program in a variable, with a file name that hides it, in a file that decodes something.
	unnamedPy = regexp.MustCompile(`(?:^|[^.\w])exec\s*\(\s*compile\s*\(\s*\w+\s*,\s*['"]<`)
	decoderPy = regexp.MustCompile(`__import__\s*\(\s*['"](?:base64|zlib|marshal|lzma|bz2|binascii)|\b(?:b64decode|b85decode|decompress|unhexlify|fromhex)\s*\(`)
	// The same in languages where it is one function call.
	decodedOther = map[string]*regexp.Regexp{
		".php": regexp.MustCompile(`(?i)(?:^|[^\w>:$])(?:eval|assert)\s*\(\s*(?:["'][^"'\n]*["']\s*\.\s*)*(?:@?\w+\s*\(\s*){0,4}(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode)\s*\(`),
		".rb":  regexp.MustCompile(`\beval\s*\(?\s*(?:Zlib\S*\(\s*)?(?:Base64\.\w*decode64\b|\[[^\]\n]*\]\.pack\b)`),
		".pl":  regexp.MustCompile(`\beval\s*\(?\s*(?:MIME::Base64::)?decode_base64\b`),
		".ps1": regexp.MustCompile(`(?i)(?:\biex|\bInvoke-Expression)\b[^\n]*FromBase64String|FromBase64String[^\n]*\|\s*(?:iex|Invoke-Expression)\b`),
	}
	// env | curl, and curl -d "$(env)".
	sentEnv    = regexp.MustCompile(`(?:^|[\s;&|("'\x60])(?:env|printenv|export -p)\s*\|(?:[^\n;&|]*\|)*\s*(?:(?:sudo|xargs|timeout|nohup)\s(?:[^\n;&|]*\s)?)?(?:/\S*/)?(?:curl|wget|nc)\b|\b(?:curl|wget)\b[^\n]*(?:\$\(|\x60)\s*(?:env|printenv)\s*[)|\x60]`)
	decodePipe = regexp.MustCompile(`(?i)\bbase64\s+(?:-d|--decode)\b[^\n]*` + toShell + `|(?:\beval|\b(?:ba|z|da)?sh\s+-c)\s+["']?(?:\$\(|\x60)[^\n]*\bbase64\s+(?:-d|--decode)\b|\b(?:powershell|pwsh)(?:\.exe)?["']?\s[^\n]*-e(?:nc|ncodedcommand)?\s+['"]?[A-Za-z0-9+/=]{40,}`)
	// Handing them to a program that one starts is usual, as in env: {...process.env}.
	allValues = regexp.MustCompile(`\bos\.Environ\(\)|JSON\.stringify\(\s*process\.env\s*[,)]|Object\.entries\(\s*process\.env\s*\)|[(,]\s*\{\s*\.\.\.\s*process\.env\s*[,}]|` +
		`\b(?:body|data|json|payload|params)["']?\s*:\s*(?:\{\s*\.\.\.\s*)?process\.env\s*[,})]|\b(?:post|put|fetch|request|send)\w*\s*\([^()\n]{0,200},\s*process\.env\s*[,)]|` +
		`json\.dumps\(\s*(?:dict\(\s*)?os\.environ|(?:dict|str)\(\s*os\.environ\s*\)|\b(?:data|json|params)\s*=\s*(?:\{\s*\*\*\s*)?os\.environ\b|\benv::vars\(\)`)
	sending    = regexp.MustCompile(`(?i)http\.post|\bfetch\s*\(|requests\.post|urlopen\s*\(|https?\.request|axios\.post|reqwest|\bcurl\b`)
	yamlObject = regexp.MustCompile(`(?:!!|tag:yaml\.org,2002:)python/(?:object|module)\b|^%TAG\b[^\n]*python/|\n%TAG\b[^\n]*python/`)
	allSecrets = regexp.MustCompile(`(?i)\btoJSON\(\s*secrets\s*\)`)
	sentSecret = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n]*(?:\s-d|\s-F|\s-T|--data[a-z-]*|--form|--upload-file|--post-data)[ =][ ]*(?:"(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\s"'\n])*(?:"(?:[^"\\\n]|\\.)*|'[^'\n]*)?\$\{\{\s*secrets\.`)
	bareIP     = regexp.MustCompile(`https?://([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b`)
	privateIP  = regexp.MustCompile(`^(?:127|0|10|169\.254|192\.168|100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])|172\.(?:1[6-9]|2[0-9]|3[01]))\.`)
	envValue   = regexp.MustCompile(`(?m)=[ \t]*["']?([A-Za-z0-9+/_-]{12,}={0,2})["']?[ \t]*(?:#[^\r\n]*)?\r?$`)
	pthImport  = regexp.MustCompile(`(?:^|[\r\n\x0b\x0c\x1c-\x1e\x{85}\x{2028}\x{2029}])import[ \t]`) // the line ends of Python
	wrapperURL = regexp.MustCompile(`(?m)^[ \t]*(?:distributionUrl|wrapperUrl)[ \t]*[=:][ \t]*(\S+)`)
	wrapperOK  = regexp.MustCompile(`^https\\?://(?:services\.gradle\.org|downloads\.gradle\.org|repo\.maven\.apache\.org|repo1\.maven\.org)/`)
	trustOff   = regexp.MustCompile(`\bGO(?:NO)?SUMDB=["']?(?:off|\*)|\bGOINSECURE=["']?[^\s"']|\bNODE_TLS_REJECT_UNAUTHORIZED=["']?0`)
	pipTrust   = regexp.MustCompile(`(?m)^[ \t]*(?:--trusted-host\b|(?:-i|--index-url|--extra-index-url|-f|--find-links)[ =]+http://)`)
	uvTrust    = regexp.MustCompile(`(?m)^[ \t]*(?:index-strategy[ \t]*=[ \t]*["']unsafe-|allow-insecure-host[ \t]*=[ \t]*\[[ \t\r\n]*["'])`)
	rewrites   = regexp.MustCompile(`(?i)commit\b[^\n]*--amend`)
	pushes     = regexp.MustCompile(`(?i)push\b[^\n]*(?:\s-[a-z]*f|--force)`)
	setsDate   = regexp.MustCompile(`(?im)^[ \t@]*(?:date|time)[ \t]+[%0-9]|GIT_COMMITTER_DATE|Set-Date`)
)

// around yields where the pattern matches near one of the words. Trying it on
// the whole file is a hundred times slower. Most of a match has to lie within
// 4 KB after the word.
func (s *scanner) around(data []byte, re *regexp.Regexp, words ...string) iter.Seq[int] {
	const before, tail = 200, 4 << 10
	return func(yield func(int) bool) {
		for _, word := range words {
			for at := 0; at < len(data); {
				i := bytes.Index(data[at:], []byte(word))
				if i < 0 || s.done() {
					break
				}
				at += i
				from, to := max(0, at-before), min(len(data), at+2*tail)
				for _, m := range re.FindAllIndex(data[from:to], -1) {
					if !yield(from + m[0]) {
						return
					}
				}
				at += tail
			}
		}
	}
}

// onLine is for a pattern that can begin far before the word, such as behind a
// long encoded text. It looks at each byte once.
func (s *scanner) onLine(name, rule string, data, text []byte, re *regexp.Regexp, detail string, words ...string) {
	const most = 1 << 20
	next := 0
	for line := range bytes.Lines(data) {
		start := next
		next += len(line)
		if !slices.ContainsFunc(words, func(word string) bool { return bytes.Contains(line, []byte(word)) }) {
			continue
		}
		for part := range slices.Chunk(line, most) {
			if s.done() {
				return
			}
			if at := re.FindIndex(part); at != nil {
				s.add(Review, rule, name, lineOf(text, start+at[0]), detail)
				return
			}
			start += len(part)
		}
	}
}

func lineOf(data []byte, at int) int { return 1 + bytes.Count(data[:at], []byte{'\n'}) }

// sourceRules also gets the files that the other rules read.
func (s *scanner) sourceRules(name string, data []byte) {
	base, ext := matchBase(name), path.Ext(matchBase(name))
	config := configName.MatchString(base)
	// The first place where the pattern matches around one of the words.
	find := func(severity, rule string, re *regexp.Regexp, detail string, words ...string) bool {
		for at := range s.around(data, re, words...) {
			s.add(severity, rule, name, lineOf(data, at), detail)
			return true
		}
		return false
	}
	whole := func(severity, rule string, re *regexp.Regexp, detail string) bool {
		at := re.FindIndex(data)
		if at != nil {
			s.add(severity, rule, name, lineOf(data, at[0]), detail)
		}
		return at != nil
	}
	s.hiddenText(name, data)
	if base == "readme.md" || s.done() {
		return
	}
	s.longLines(name, data, config)
	script := false
	switch ext {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".astro", "":
		script = true
	}
	if script {
		const loader = "This code stores require under another name or has names as a code mangler writes them. Attacks on source repositories add code like this. Read it before you run anything here."
		level := Review
		if config || startupHelper(name) || editorHelper(name) {
			level = High
		}
		if !find(level, "hidden-loader", loaderName, loader, "global", "_$_") && bytes.Count(data, []byte("_0x")) > 2 && len(mangled.FindAllIndex(data, 3)) == 3 {
			whole(level, "hidden-loader", mangled, loader)
		}
		if !find(Review, "decoded-code", decodedJS, "This code decodes a text and runs the result. Find out what it runs.", "eval", "Function", "runIn") &&
			!find(Review, "decoded-code", givenJS, "This code runs a text that it gets while it runs, with access to everything. Find out where the text comes from.", "Function") && config {
			whole(Review, "decoded-code", dynamic, "A build configuration runs a text as code. Find out what it runs.")
		}
	}
	if ext == ".py" || ext == ".pyw" || ext == ".pth" {
		const detail = "This code decodes a text and runs the result. Find out what it runs."
		if !find(Review, "decoded-code", decodedPy, detail, "exec", "eval") {
			for at := range s.around(data, unnamedPy, "exec") {
				if decoderPy.Match(data) {
					s.add(Review, "decoded-code", name, lineOf(data, at), detail)
				}
				break
			}
		}
	}
	if ext == ".pth" && !installed(path.Dir(name)) && !strings.HasPrefix(base, "__editable__") {
		whole(Review, "python-startup", pthImport, "Python runs this line at every start if the file is in the folder of its packages. Read it before you install this project.")
	}
	github := strings.Contains("/"+fold(name), "/.github/")
	commands := data // with joined lines
	if github || ext == ".ps1" || ext == ".sh" || ext == ".bat" || ext == ".cmd" || ext == "" || bytes.Contains(data, []byte("base64 ")) || bytes.Contains(data, []byte("curl")) || bytes.Contains(data, []byte("wget")) {
		commands = continued(data, commentMark(name), lineEnd(name))
	}
	s.onLine(name, "download-pipeline", commands, data, decodePipe, "An encoded text is decoded and started as a command. Decode it and read it first.", "base64 ", "owershell", "OWERSHELL", "owerShell", "pwsh")
	if re := decodedOther[ext]; re != nil {
		for at := range s.around(commands, re, "eval", "assert", "romBase64String") {
			s.add(Review, "decoded-code", name, lineOf(data, at), "This code decodes a text and runs the result. Find out what it runs.")
			break
		}
	}
	switch ext {
	case ".sh", ".bash", ".zsh", ".yml", ".yaml", ".json", "":
		s.onLine(name, "environment-upload", commands, data, sentEnv, "This command sends all environment variables to another machine. They often hold keys and passwords. Check where they go.", "env", "export -p")
	}
	seen := 0 // no call before this place, so look at each byte about once
	for at := range s.around(data, allValues, "os.Environ", "process.env", "os.environ", "env::vars") {
		if at < seen-600 {
			seen = 0 // the next word starts at the top again
		}
		from, to := max(0, at-500, seen-40), min(len(data), at+600)
		if seen = to; sending.Match(data[from:to]) {
			s.add(Review, "environment-upload", name, lineOf(data, at), "This code reads all environment variables near a network call. They often hold keys and passwords. Check what it sends.")
			break
		}
	}
	switch {
	case ext == ".yml" || ext == ".yaml":
		find(Review, "unsafe-yaml", yamlObject, "This YAML file asks Python to build an object, which can run code. Check the value and what loads the file.", "!!python/", "yaml.org,2002:python/", "%TAG")
		if github {
			s.workflow(name, commands, data)
		}
	case strings.HasPrefix(base, ".env"):
		for _, at := range envValue.FindAllSubmatchIndex(data, 200) {
			value := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(string(data[at[2]:at[3]]), "="))
			if plain, err := base64.RawStdEncoding.DecodeString(value); err == nil && (bytes.HasPrefix(plain, []byte("http://")) || bytes.HasPrefix(plain, []byte("https://"))) {
				s.add(Review, "encoded-address", name, lineOf(data, at[2]), "This value is an encoded web address. Ordinary projects do not encode one. Find the code that uses it.")
				break
			}
		}
		if base == ".envrc" {
			whole(Review, "policy-override", trustOff, "The project switches off a check of downloaded code.")
		}
	case base == "makefile" || base == "gnumakefile":
		whole(Review, "policy-override", trustOff, "The project switches off a check of downloaded code.")
	case base == "gradle-wrapper.properties" || base == "maven-wrapper.properties":
		for _, at := range wrapperURL.FindAllSubmatchIndex(data, 8) {
			if !wrapperOK.Match(data[at[2]:at[3]]) {
				s.add(Review, "tool-override", name, lineOf(data, at[2]), "The project downloads its build tool from another place than its makers use. Check the address before you start the wrapper.")
				break
			}
		}
	case requirements(base):
		whole(Review, "source-transport", pipTrust, "pip takes packages for this project without a certificate check. Verify the source.")
	case base == "uv.toml" || base == "pyproject.toml":
		whole(Review, "policy-override", uvTrust, "The project loosens how uv chooses or checks a package source. Review the sources.")
	case ext == ".bat" || ext == ".cmd" || ext == ".ps1" || ext == ".sh" || ext == "":
		if rewrites.Match(commands) && pushes.Match(commands) && setsDate.Match(commands) {
			s.add(Review, "history-rewrite", name, 0, "This script sets a date, changes the last commit and forces a push. Malware that spreads through repositories uses such a script.")
		}
	}
}

// A workflow runs at GitHub and not on this machine, but it gets the secrets
// of everybody who copies the project and turns Actions on.
func (s *scanner) workflow(name string, data, text []byte) {
	const detail = "A workflow hands over all secrets, or sends one with a download tool. Check where they go before you turn on Actions in a copy of this project."
	for _, re := range []*regexp.Regexp{allSecrets, sentSecret} {
		if at := re.FindIndex(data); at != nil {
			s.add(Review, "workflow-secrets", name, lineOf(text, at[0]), detail)
			return
		}
	}
	for _, at := range bareIP.FindAllSubmatchIndex(data, 50) {
		if !privateIP.Match(data[at[2]:at[3]]) {
			s.add(Review, "workflow-secrets", name, lineOf(text, at[0]), "A workflow contacts a bare network address instead of a name. Check what it sends there.")
			return
		}
	}
}

func (s *scanner) hiddenText(name string, data []byte) {
	run := 0
	for at := 0; at < len(data); {
		if data[at] < utf8.RuneSelf {
			at++
			run = 0
			continue
		}
		r, n := utf8.DecodeRune(data[at:])
		at += n
		if !ignorable(r) {
			run = 0
			continue
		}
		if run++; run == hiddenRun {
			s.add(High, "hidden-text", name, lineOf(data, at), strconv.Itoa(hiddenRun)+" or more characters in a row are invisible in an editor. Attacks hide code like this.")
			return
		}
	}
}

// longLines looks for code behind one gap of 200 columns or more. That is less
// strict than the rule for build configurations, which adds up smaller gaps:
// packed libraries have many of those (MEASURED: 17 of 284 projects). In a
// configuration file a very long line is a sign too, because a gap is easy to
// leave out.
func (s *scanner) longLines(name string, data []byte, config bool) {
	if config {
		number := 0
		for line := range bytes.Lines(data) {
			if number++; len(line) > longLine && !wideGap(line, true) { // else it has a finding
				s.add(Review, "long-line", name, number, "A build configuration has a very long line. Attacks add code at its end. Inspect the full line.")
				break
			}
		}
	}
	if config || startupHelper(name) || editorHelper(name) || !codeFile(name, data) {
		return // the first three have their own rule
	}
	comment, last, note := -1, -1, false
	for start, at := range farText(data) {
		if start != last {
			line, _, _ := bytes.Cut(data[start:], []byte("\n"))
			line = bytes.TrimSpace(line)
			end := bytes.Index(line, []byte("*/"))
			last, note = start, bytes.HasPrefix(line, []byte("*")) && (end < 0 || end == len(line)-2)
		}
		if note { // nearly always the text of a comment, so look further
			if comment < 0 {
				comment = at
			}
			continue
		}
		s.add(High, "padded-source", name, lineOf(data, at), farDetail)
		return
	}
	if comment >= 0 {
		s.add(Review, "padded-source", name, lineOf(data, comment), farDetail)
	}
}

const farDetail = "Text follows an unusually wide gap, where an editor does not show it. Inspect the full line."

// farText finds each text behind a gap of 200 columns, and where its line
// starts. The gap can also be the start of the line.
func farText(data []byte) iter.Seq2[int, int] {
	return func(yield func(start, at int) bool) {
		start, run := 0, 0
		for at := 0; at < len(data); {
			r, n := rune(data[at]), 1
			if r >= utf8.RuneSelf {
				r, n = utf8.DecodeRune(data[at:])
			}
			at += n
			if r == '\n' {
				start, run = at, 0
				continue
			}
			if r == ' ' || r == '\t' || r >= utf8.RuneSelf || r < ' ' {
				if w := blank(r); w > 0 {
					run += w
					continue
				}
			}
			if run >= wideRun && !yield(start, at) {
				return
			}
			run = 0
		}
	}
}

// hasFarText looks at a command of a JSON file, where \\t stands for a tab.
func hasFarText(command string) bool {
	for range farText([]byte(command)) {
		return true
	}
	return false
}

// codeFile tells a file whose lines are commands or code. Data and texts often
// have wide gaps.
func codeFile(name string, data []byte) bool {
	base := matchBase(name)
	switch path.Ext(base) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".astro", ".py", ".pyw", ".pth", ".rb", ".php",
		".go", ".rs", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".lua", ".pl":
		return true
	case ".yml", ".yaml":
		return strings.Contains("/"+fold(name), "/.github/")
	case "":
		switch base {
		case "makefile", "gnumakefile", "dockerfile":
			return true
		}
		switch matchBase(path.Dir(name)) {
		case ".husky", "hooks", ".githooks", ".git-hooks":
			return true
		}
		return bytes.HasPrefix(data, []byte("#!"))
	}
	return base == "package.json" || base == "composer.json" || base == ".envrc" || workspaceFile(name) || base == "tasks.json" && candidate(name)
}

// continued puts a command that goes on in the next line into one line, without
// moving any byte to another place. A comment does not go on.
func continued(data []byte, comment string, mark byte) []byte {
	out, start := data, 0
	for line := range bytes.Lines(data) {
		start += len(line)
		text := bytes.TrimRight(line, " \t\r\n")
		if len(text) == 0 || len(text) == len(line) || bytes.HasPrefix(bytes.TrimLeft(text, " \t"), []byte(comment)) {
			continue
		}
		from := start - len(line) + len(text)
		switch last := text[len(text)-1]; {
		case last == '|':
		case last == mark && bytes.Equal(bytes.TrimRight(line, "\r\n"), text):
			from--
		default:
			continue
		}
		if &out[0] == &data[0] {
			out = bytes.Clone(data)
		}
		for i := from; i < start; i++ {
			out[i] = ' '
		}
	}
	return out
}
