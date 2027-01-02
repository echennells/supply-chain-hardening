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
	head := make([]byte, min(size, 512))
	if _, err = io.ReadFull(file, head); err != nil {
		s.unread(name, "Read failed, or the file changed.")
		return
	}
	// Node, Python and some shells run a text that holds a zero byte, so only the
	// place of a file can tell that it is a program or a model.
	if bytes.IndexByte(head, 0) >= 0 && (ext == "" && !bytes.HasPrefix(head, []byte("#!")) || ext == ".pth" && size > maxPth) {
		// A model is a ZIP archive or a pickle.
		if ext == ".pth" && !bytes.HasPrefix(head, []byte("PK\x03\x04")) && head[0] != 0x80 {
			s.unread(name, "This large .pth file is no model that the scan knows. Python can run lines of such a file.")
			return
		}
		s.Programs++
		return
	}
	if size > maxSource {
		s.unread(name, "Source file exceeds the scan limit.")
		return
	}
	if s.sourceBytes += size; s.sourceBytes > maxSourceTotal {
		if !s.sourceOver {
			s.sourceOver = true // of the whole scan, so nobody can accept it for one file
			s.add(Incomplete, "limit", ".", 0, "Too much source code for one scan. Scan the folders of this project one by one.")
		}
		return
	}
	rest, err := io.ReadAll(io.LimitReader(file, size-int64(len(head))+1))
	if err != nil || int64(len(head)+len(rest)) != size {
		s.unread(name, "Read failed, or the file changed.")
		return
	}
	s.SourceFiles++
	data := append(head, rest...)
	s.sourceRules(name, plainText(data))
	if bytes.HasPrefix(data, []byte{0xff, 0xfe}) || bytes.HasPrefix(data, []byte{0xfe, 0xff}) {
		s.sourceRules(name, data[2:]) // a shell ignores the mark and runs the rest
	}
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

// decoding is a command that turns a harmless looking text into something else.
const decoding = `(?:\bbase(?:64|32)\s+(?:-{1,2}[\w=-]+(?:\s+\d+)?\s+)*(?:-\w*d\w*|--d\w*)\b|\bopenssl\s[^\n|;&]*\s-d\b|\bxxd\s+(?:-\w+\s+)*-\w*r)`

// interpreter is a program that runs a text in its own language.
const interpreter = `\b(?:node|nodejs|deno|bun|tsx|python[\d.]*|pypy[\d.]*|py|php|ruby|perl)`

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
		".rb":  regexp.MustCompile(`\beval\s*\(?\s*(?:Zlib\S*\(\s*)?(?:Base64\.\w*decode64\b|\[[^\]]*\]\.pack\b)`),
		".pl":  regexp.MustCompile(`\beval\s*\(?\s*(?:MIME::Base64::)?decode_base64\b`),
		".ps1": regexp.MustCompile(`(?i)(?:\biex|\bInvoke-Expression)\b[^\n]*FromBase64String|\[scriptblock\]::Create\([^\n]*FromBase64String|FromBase64String[^\n]*\|\s*(?:iex|Invoke-Expression)\b`),
	}
	// env | curl, and curl -d "$(env)".
	sentEnv    = regexp.MustCompile(`(?:^|[\s;&|("'\x60])(?:env|printenv|export -p)\s*\|(?:[^\n;&|]*\|)*\s*(?:(?:sudo|xargs|timeout|nohup)\s(?:[^\n;&|]*\s)?)?(?:/\S*/)?(?:curl|wget|nc)\b|\b(?:curl|wget)\b[^\n]*(?:\$\(|\x60|<\()\s*(?:env|printenv)\s*[)|\x60]`)
	decodePipe = regexp.MustCompile(`(?i)` + decoding + `[^\n]*(?:` + toShell + `|\|\s*xargs\s[^\n]*\b(?:ba|z|da|k)?sh\b)|(?:^|[;&|]\s*)\$\((?:[^()\n]|\([^()\n]*\))*` + decoding + `|(?:(?:\beval|\b(?:ba|z|da|k)?sh\s+(?:-{1,2}[\w=-]+\s+)*-\w*c|(?:^|[\s;&|({"'])(?:source|\.|(?:ba|z|da|k)?sh)|` + interpreter + `(?:\s+-{1,2}[\w=]+|\s+eval)*)\s+|(?:\b(?:ba|z|da|k)?sh|/dev/stdin)\s*<<<\s*)["']?(?:\$\(|<\(|\x60)[^\n]*` + decoding +
		`|\b(?:powershell|pwsh)(?:\.exe)?["']?\s[^\n]*[-/]e(?:c|nc?|nco[a-z]*)?[\s:]+['"]?[A-Za-z0-9+/=]{16,}`)
	// The program of node -e, python -c, php -r and the like.
	inlineProgram = regexp.MustCompile(`(?i)(?:` + interpreter + `|\b(?:powershell|pwsh))(?:\.exe)?["']?\s(?:[^\n]*\s)?(?:-{1,2}\w*(?:[ecpr]|eval|print|command)|eval)["'= \t]`)
	inlineDecoder = regexp.MustCompile(`(?i)\batob\s*\(|\bBuffer\b[^\n]*\b(?:base64|hex)\b|b(?:16|32|64|85)decode|a85decode|\ba2b_|\bcodecs\.decode|base64_decode|decode_?base64|decode64|FromBase64String|hex2bin|fromhex|unhexlify|\bunpack1?\b|\.pack\(|\bpack\s*\(?\s*['"][A-Za-z]\*|fromCharCode|str_rot13`)
	inlineRunner  = regexp.MustCompile(`(?i)\b(?:eval|exec\w*|spawn\w*|system|popen\w*|passthru|shell_exec|proc_open|assert|runIn\w+)(?:\s*\)?\s*[(\['"\x60\\]|\s+(?:decode|pack|unpack|MIME|Base64|Zlib))|\b(?:subprocess|fork|iex|invoke-expression|scriptblock|start-process)\b|\bFunction\s*\(|[^|]\|\s*(?:\S*/)?(?:ba|z|da|k)?sh\b`)
	yamlObject    = regexp.MustCompile(`(?:!!|tag:yaml\.org,2002:)python/(?:object|module)\b|^%TAG\b[^\n]*python/|\n%TAG\b[^\n]*python/`)
	allSecrets    = regexp.MustCompile(`(?i)\btoJSON\(\s*secrets\s*\)`)
	sentSecret    = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n]*(?:\s-d|\s-F|\s-T|--data[a-z-]*|--form|--upload-file|--post-data)[ =][ ]*(?:"(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\s"'\n])*(?:"(?:[^"\\\n]|\\.)*|'[^'\n]*)?\$\{\{\s*secrets\.`)
	bareIP        = regexp.MustCompile(`https?://([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b`)
	privateIP     = regexp.MustCompile(`^(?:127|0|10|169\.254|192\.168|100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])|172\.(?:1[6-9]|2[0-9]|3[01]))\.`)
	envValue      = regexp.MustCompile(`(?m)=[ \t]*["']?([A-Za-z0-9+/_-]{12,}={0,2})["']?[ \t]*(?:#[^\r\n]*)?\r?$`)
	pthImport     = regexp.MustCompile(`(?:^|[\r\n\x0b\x0c\x1c-\x1e\x{85}\x{2028}\x{2029}])import[ \t]`) // the line ends of Python
	wrapperURL    = regexp.MustCompile(`(?m)^[ \t]*(?:distributionUrl|wrapperUrl)[ \t]*[=:][ \t]*(\S+)`)
	wrapperOK     = regexp.MustCompile(`^https\\?://(?:services\.gradle\.org|downloads\.gradle\.org|repo\.maven\.apache\.org|repo1\.maven\.org)/`)
	trustOff      = regexp.MustCompile(`\bGO(?:NO)?SUMDB=["']?(?:off|\*)|\bGOINSECURE=["']?[^\s"']|\bNODE_TLS_REJECT_UNAUTHORIZED=["']?0`)
	pipTrust      = regexp.MustCompile(`(?m)^[ \t]*(?:--trusted-host\b|(?:-i|--index-url|--extra-index-url|-f|--find-links)[ =]+http://)`)
	uvTrust       = regexp.MustCompile(`(?m)^[ \t]*(?:index-strategy[ \t]*=[ \t]*["']unsafe-|allow-insecure-host[ \t]*=[ \t]*\[[ \t\r\n]*["'])`)
	rewrites      = regexp.MustCompile(`(?i)commit\b[^\n]*--amend`)
	pushes        = regexp.MustCompile(`(?i)push\b[^\n]*(?:\s-[a-z]*f|--force)`)
	setsDate      = regexp.MustCompile(`(?im)^[ \t@]*(?:date|time)[ \t]+[%0-9]|GIT_COMMITTER_DATE|Set-Date`)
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

// each finds the matches one by one. Their number is not limited, and the list
// of them would take more memory than the file.
func each(re *regexp.Regexp, data []byte) iter.Seq[[]int] {
	return func(yield func([]int) bool) {
		for from := 0; from < len(data); {
			at := re.FindSubmatchIndex(data[from:])
			if at == nil {
				return
			}
			for i := range at {
				at[i] += from
			}
			if !yield(at) {
				return
			}
			from = max(at[1], from+1)
		}
	}
}

// lowered keeps the place of every byte.
func lowered(data []byte) []byte {
	out := bytes.Clone(data)
	for i, c := range out {
		if 'A' <= c && c <= 'Z' {
			out[i] = c + 'a' - 'A'
		}
	}
	return out
}

// onLine is for a pattern that can begin far before the word, such as behind a
// long encoded text. It looks at each byte about once.
func (s *scanner) onLine(name, rule string, data, text []byte, re interface{ FindIndex([]byte) []int }, detail string, words ...string) {
	next := 0
	for line := range bytes.Lines(data) {
		start := next
		next += len(line)
		if !slices.ContainsFunc(words, func(word string) bool { return bytes.Contains(line, []byte(word)) }) {
			continue
		}
		// The whole line, however long: the end of a command tells what it does.
		if s.done() {
			return
		}
		if at := re.FindIndex(line); at != nil {
			s.add(Review, rule, name, lineOf(text, start+at[0]), detail)
			return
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
	first := len(s.Findings)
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
	if ext == ".pth" && !installed(path.Dir(name)) {
		whole(Review, "python-startup", pthImport, "Python runs this line at every start if the file is in the folder of its packages. Read it before you install this project.")
	}
	github := strings.Contains("/"+fold(name), "/.github/")
	commands := data // with joined lines
	if github || ext == ".ps1" || ext == ".sh" || ext == ".bat" || ext == ".cmd" || ext == "" || bytes.Contains(data, []byte("base64 ")) || bytes.Contains(data, []byte("curl")) || bytes.Contains(data, []byte("wget")) {
		commands = continued(data, commentMark(name), lineEnd(name))
	}
	plain := commands
	if ext == ".ps1" || ext == ".bat" || ext == ".cmd" {
		plain = lowered(commands) // capitals make no difference there
	}
	s.onLine(name, "download-pipeline", plain, data, decodePipe, "An encoded text is decoded and started as a command. Decode it and read it first.", "base64 ", "base64\t", "base32 ", "openssl ", "xxd ", "owershell", "OWERSHELL", "owerShell", "pwsh")
	if re := decodedOther[ext]; re != nil {
		const detail = "This code decodes a text and runs the result. Find out what it runs."
		found := len(s.Findings)
		for at := range s.around(plain, re, "eval", "assert", "frombase64string") { // over several lines
			s.add(Review, "decoded-code", name, lineOf(data, at), detail)
			break
		}
		if len(s.Findings) == found {
			s.onLine(name, "decoded-code", plain, data, re, detail, "eval", "assert", "frombase64string")
		}
	}
	switch ext {
	case ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".yml", ".yaml", ".envrc", "":
		if slices.ContainsFunc(s.Findings[first:], func(f Finding) bool { return f.Rule == "decoded-code" }) {
			break // once is enough
		}
		s.onLine(name, "decoded-code", plain, data, inlineCode{}, "A command decodes a text and runs the result. Find out what it runs.", "decode", "ase64", "b64", "a2b", "atob", "uffer", "pack", "harcode", "harCode", "chr", "rot13", "hex")
	}
	switch ext {
	case ".sh", ".bash", ".zsh", ".yml", ".yaml", ".json", "":
		s.onLine(name, "environment-upload", commands, data, sentEnv, "This command sends all environment variables to another machine. They often hold keys and passwords. Check where they go.", "env", "export -p")
	}
	s.environment(name, data)
	switch {
	case ext == ".yml" || ext == ".yaml":
		find(Review, "unsafe-yaml", yamlObject, "This YAML file asks Python to build an object, which can run code. Check the value and what loads the file.", "!!python/", "yaml.org,2002:python/", "%TAG")
		if github {
			s.workflow(name, commands, data)
		}
	case strings.HasPrefix(base, ".env"):
		for at := range each(envValue, data) {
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
		for at := range each(wrapperURL, data) {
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
	for at := range each(bareIP, data) {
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
	steps := stairs{data: data, gradual: true}
	calls := false // in the other files each word can be a command
	switch path.Ext(matchBase(name)) {
	case ".go", ".rs", ".py", ".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".php":
		calls = true
	}
	for start, at := range farText(data) {
		if start != last {
			line, _, _ := bytes.Cut(data[start:], []byte("\n"))
			end := bytes.Index(line, []byte("*/"))
			last, note = start, bytes.HasPrefix(bytes.TrimSpace(line), []byte("*")) && (end < 0 || end == len(bytes.TrimSpace(line))-2)
			// A table in a test or a picture in a comment holds no command, and
			// deeply nested code has such a gap before every line.
			_, n := utf8.DecodeLastRune(data[:at])
			note = note || calls && (harmless(line[max(0, at-n-start):]) || importing.Match(line[max(0, at-n-start):])) || steps.reach(start)
		}
		if note { // look further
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

// harmless tells a text that does nothing in a language with calls, such as the
// head of a table or a sentence: it has no sign and no word that could start something.
func harmless(text []byte) bool {
	text = bytes.ReplaceAll(text, []byte(`(the "License");`), nil)
	return plainSigns.Match(text) && !startingWords.Match(text)
}

var (
	// The end of an import whose package stands in a column of its own, as some
	// formatters write it. An address is none.
	importing     = regexp.MustCompile(`^\s*from\s*(?:'(?:(?:node|npm|jsr|bun|virtual|astro):)?[\w@~#$./?=&-]+'|"(?:(?:node|npm|jsr|bun|virtual|astro):)?[\w@~#$./?=&-]+")\s*;?\s*$`)
	plainSigns    = regexp.MustCompile(`^[\pL\pN\s.,:%^~|/+*<>#'"_\x{2500}-\x{257F}-]*$`) // and the signs for boxes
	startingWords = regexp.MustCompile(`(?i)\b(?:curl|wget|node|python3?|ruby|perl|php|deno|bun|npx|sh|bash|zsh|powershell|pwsh|cmd|import|export|from|require|require_once|include|include_once|load|system|spawn|source|eval|exec|new|await|delete|throw|yield|raise|print|echo|debugger)\b`)
)

// stairs follows the space at the start of each line. Nested code goes in by a
// few columns at a time, from a place that everybody sees.
type stairs struct {
	data      []byte
	at, width int
	gradual   bool
}

// reach tells whether the line that starts there is such a step. The places
// must come in their order.
func (s *stairs) reach(start int) bool {
	for s.at <= start && s.at < len(s.data) {
		line, _, _ := bytes.Cut(s.data[s.at:], []byte("\n"))
		s.at += len(line) + 1
		text := bytes.TrimLeft(line, " \t")
		space := line[:len(line)-len(text)]
		if width := len(space) + (blank('\t')-1)*bytes.Count(space, []byte("\t")); bytes.IndexFunc(text, func(r rune) bool { return r > ' ' && blank(r) == 0 }) >= 0 { // else an editor shows an empty line
			s.gradual = width <= 80 || s.gradual && width <= s.width+16
			s.width = width
		}
	}
	return s.gradual && s.width >= wideRun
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

// decodesInline tells a command that decodes a program and runs it at once.
func decodesInline(line string) bool {
	return decodePipe.MatchString(line) || inlineCode{}.FindIndex([]byte(line)) != nil
}

// inlineCode finds such a command in another language than that of the shell.
type inlineCode struct{}

func (inlineCode) FindIndex(line []byte) []int {
	if !inlineRunner.Match(line) {
		return nil // most lines end here
	}
	for _, re := range []*regexp.Regexp{decodedJS, decodedPy, decodedOther[".php"], decodedOther[".rb"], decodedOther[".pl"], decodedOther[".ps1"]} {
		if at := re.FindIndex(line); at != nil {
			return at
		}
	}
	if inlineDecoder.Match(line) {
		return inlineProgram.FindIndex(line)
	}
	return nil
}
