//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"regexp"
)

// A list of the ways to send all environment variables away always misses some.
// So the rule starts from every place that takes all of them near a network call,
// and lets it go only if the code takes single values, hands them to a program
// that it starts, or to a function that the scan does not follow.

const (
	envReach = 1500     // bytes that belong to one piece of code
	envWork  = 64 << 20 // looking at more than this takes too long
	envDepth = 4        // from one variable to the next
)

var (
	allEnv = regexp.MustCompile(`\bprocess\.env\b|\b(?:os\.)?environ\b|\bos\.Environ\(\)|\b(?:std::)?env::vars(?:_os)?\(\)`)
	barePy = regexp.MustCompile(`(?m)^[ \t]*from os import [^\n]*\benviron\b`)
	// Behind the variables: one of them is taken, or they are set.
	oneJS  = regexp.MustCompile(`^\s*!?\s*(?:\[|\?[^?]|\.[^.]|=[^=>]|&&)`)
	castJS = regexp.MustCompile(`^\s+as\s+[^\n()]{1,80}\)`) // (process.env as any).X
	onePy  = regexp.MustCompile(`^\s*(?:\[|=[^=]|\.)`)
	allPy  = regexp.MustCompile(`^\s*\.(?:items|copy|values|keys)\(`)
	// Before them: they are changed or only looked at.
	untaken = regexp.MustCompile(`(?:\bObject\.assign\(|\bpatch\.dict\(|\b(?:set|del)attr\(|\blen\(|\btypeof\s|(?:\b(?:const|let|var)\s*|[(;\n]\s*)\{[^{}]*\}\s*=|!)\s*$`)
	restOf  = regexp.MustCompile(`\{[^{}]*\.\.\.([A-Za-z_$][\w$.]*)\s*\}\s*=\s*$`) // const { A, ...rest } =
	loops   = regexp.MustCompile(`\bfor\b[^\n;]{1,200}\b(?:in|of)\s*$|\brange\s*$`)
	member  = regexp.MustCompile(`\bin\s*$`)

	sending = regexp.MustCompile(`(?i)\bhttp\.(?:post|get|NewRequest|client)|\bfetch\s*\(|\b(?:requests|httpx|axios|got|needle|superagent|request|undici|urllib3)\.(?:get|post|put|patch|request|session|client)|\b(?:axios|got)\s*\(|urlopen\s*\(|https?['"]?\s*\)?\.(?:request|get)\s*\(|` +
		`\bHTTPS?Connection\b|\bClientSession\b|\b_?(?:client|session|conn|agent|api|http|s|c)\.(?:post|put|patch|request|send)\w*\s*\(|\bsendBeacon\b|\bXMLHttpRequest\b|\bWebSocket\s*\(|\bnet\.(?:Dial|connect|createConnection)|\bsocket\.(?:socket|create_connection)|\bdns\.(?:resolve|lookup)|\$\.(?:post|ajax)|reqwest|\bureq::|\bcurl\b`)
	assigned = regexp.MustCompile(`(?:^|[^\w$.)\]])([A-Za-z_$][\w$.]*)(?:\s*,\s*(?:_|err|ok))?\s*(?::(?:[\w. \t|&{}:?'"]|<[^=;\n]*>|\[[^=;\n]*\])+)?\s*[:+]?=\s*(?:[^=>\s;(){}\[\]'"\x60]|'[^'\n]*'|"[^"\n]*"|[ \t])*$`)

	programs    = regexp.MustCompile(`(?i)^(?:\w*spawn\w*|exec\w*|fork\w*|run\w*|popen\w*|call|check_call|check_output|getoutput|create_subprocess\w*|command\w*|cmd|envs?|start\w*|launch\w*|system|shell|\$)$`)
	senders     = regexp.MustCompile(`(?i)^(?:post\w*|put|patch|get|request\w*|fetch\w*|axios|got|needle|superagent|urlopen|NewRequest\w*|send\w*|write|end|json|form|body|query|ajax|publish|lookup|resolve\w*)$`)
	serializers = regexp.MustCompile(`^(?:stringify|dumps|format!?|urlencode|Marshal\w*|Encode|WriteString|URLSearchParams|btoa|b64encode|encodeURIComponent)$`)
	keepers     = regexp.MustCompile(`(?i)^(?:log|f?print\w*|info|debug|warn|warning|error|writeFile\w*|if|while|switch|expect|assert\w*)$`)
	blocks      = regexp.MustCompile(`(?:=>|[);}]|\b(?:else|try|do|finally|loop|unsafe|async|move))\s*$|^\s*$`)
	methods     = regexp.MustCompile(`^\.(?:items|values|copy|keys|map|flatMap|filter|forEach|reduce|join|iter|into_iter|entries|toString|encode|collect)\(`)
	pyText      = regexp.MustCompile(`\b[fF]["'][^"'\n]*$`)    // f"{os.environ}
	typeBefore  = regexp.MustCompile(`[&*\w.\[\]]+(?:\{\})?$`) // map[string]any{
	eachOf      = regexp.MustCompile(`^[\s)]*\.(?:forEach|map|flatMap|filter|reduce)\(`)
)

type envCode struct {
	data   []byte
	work   int
	python bool // f(NAME=value) gives a value to a call
}

func (s *scanner) environment(name string, data []byte) {
	e, bare, asked := envCode{data: data}, false, false
	for _, word := range []string{"process.env", "nviron", "env::vars"} {
		clear := 0 // no network call before this place
		for next := 0; ; {
			i := bytes.Index(data[next:], []byte(word))
			if i < 0 || s.done() {
				break
			}
			from := max(0, next+i-8)
			next += i + len(word)
			m := allEnv.FindIndex(data[from:min(len(data), next+8)])
			if m == nil {
				continue
			}
			at, end := from+m[0], from+m[1]
			if e.python = data[end-1] == 'n'; e.python && data[at] == 'e' { // the others end with v or )
				if !asked {
					asked, bare = true, barePy.Match(data)
				}
				if !bare {
					continue
				}
			}
			near := min(len(data), at+envReach)
			if clear >= near {
				continue
			}
			low, far := max(clear, at-envReach), min(len(data), near+16<<10)
			if call := sending.FindIndex(data[low:far]); call != nil {
				clear = low + call[0]
			} else if clear = far; far < len(data) {
				clear = far - 60 // a call can go over the end
			}
			if clear >= near {
				continue
			}
			if e.taken(at, end) && e.leaves(at, end, 0) || e.work > envWork {
				s.add(Review, "environment-upload", name, lineOf(data, at), "This code takes all environment variables near a network call. They often hold keys and passwords. Check what it sends.")
				return
			}
		}
	}
}

// taken tells whether the code at this place takes all variables at once.
func (e *envCode) taken(at, end int) bool {
	before, after := e.data[max(0, at-300):at], e.data[end:min(len(e.data), end+120)]
	e.work += len(before)
	if e.data[at] == 'p' && len(before) > 0 && before[len(before)-1] == '(' && (len(before) < 2 || !wordByte(before[len(before)-2])) {
		after = after[len(castJS.Find(after)):]
	}
	if e.data[at] == 'p' && oneJS.Match(after) || e.python && onePy.Match(after) && !allPy.Match(after) {
		return false
	}
	if n := len(before); n > 0 && len(after) > 0 && before[n-1] == after[0] && (after[0] == '\'' || after[0] == '"') {
		return false // only its name, as in patch("os.environ", ...)
	}
	line := before[bytes.LastIndexByte(before, '\n')+1:]
	if text := bytes.TrimLeft(line, " \t"); bytes.HasPrefix(text, []byte("//")) || bytes.HasPrefix(text, []byte("#")) || bytes.HasPrefix(text, []byte("*")) {
		return false
	}
	return restOf.Match(before) || !untaken.Match(before) && (!member.Match(before) || loops.Match(before))
}

// leaves tells whether the value between at and end goes into a call that sends
// something or makes a text of it, or into a loop.
func (e *envCode) leaves(at, end, depth int) bool {
	low := max(0, at-envReach)
	written, loop := false, false
	for from := at; ; {
		if e.work += from - low; e.work > envWork {
			return true
		}
		before := e.data[max(low, from-200):from]
		if m := restOf.FindSubmatch(before); m != nil {
			return e.used(string(m[1]), end, depth)
		}
		open, name := e.opening(low, from)
		if loops.Match(before) {
			loop = true
		} else if m := assigned.FindSubmatch(before); m != nil && (!e.python || open < 0 || e.data[open] != '(' || definition(e.data[low:open])) {
			return written || e.used(string(m[1]), end, depth)
		}
		if open < 0 {
			return loop || written || eachOf.Match(e.data[end:min(len(e.data), end+100)])
		}
		switch {
		case e.data[open] != '(': // an object, a list or a block
			if name != "$" && programs.MatchString(name) {
				return false
			}
		case senders.MatchString(name):
			return true
		case programs.MatchString(name), keepers.MatchString(name):
			return false
		case serializers.MatchString(name):
			written = true
		}
		if c := e.data[max(low, open-200):open]; e.data[open] == '{' && len(c) > 0 {
			text := -1
			if c[len(c)-1] == '$' {
				text = bytes.LastIndexByte(c, '`')
			} else if at := pyText.FindIndex(c); at != nil {
				text = at[0]
			} else if at := typeBefore.FindIndex(c); at != nil {
				from = max(low, open-200) + at[0]
				continue
			}
			if text >= 0 {
				from, written = max(low, open-200)+text, true
				continue
			}
		}
		from = open - len(name)
		for from > low && (wordByte(e.data[from-1]) || e.data[from-1] == '.' || e.data[from-1] == ':') && e.data[open] == '(' {
			from--
		}
	}
}

func definition(before []byte) bool {
	line := before[bytes.LastIndexByte(before, '\n')+1:]
	return bytes.Contains(line, []byte("def ")) || bytes.Contains(line, []byte("lambda"))
}

func wordByte(c byte) bool {
	return c == '_' || c == '$' || '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z'
}

// opening finds the bracket that is still open at this place, and the word before
// it. It is -1 at the start of a statement or of a block.
func (e *envCode) opening(low, from int) (int, string) {
	depth := 0
	for i := from - 1; i >= low; i-- {
		c := e.data[i]
		switch c {
		case ')', ']', '}', '(', '[', '{':
			if i > 0 && i+1 < len(e.data) && e.data[i-1] == e.data[i+1] && (e.data[i-1] == '\'' || e.data[i-1] == '"') {
				continue
			}
		case ';':
			if depth == 0 {
				return -1, ""
			}
			continue
		default:
			continue
		}
		if c == ')' || c == ']' || c == '}' {
			depth++
			continue
		}
		if depth > 0 {
			depth--
			continue
		}
		before := e.data[max(0, i-80):i]
		if c == '{' && !bytes.HasSuffix(before, []byte("interface{}")) && blocks.Match(before) {
			return -1, ""
		}
		to := len(bytes.TrimRight(before, " \t!?"))
		if c != '(' {
			to = len(before)
		}
		start := to
		for start > 0 && wordByte(before[start-1]) {
			start--
		}
		return i, string(before[start:to])
	}
	return -1, ""
}

// used follows a variable that got the value. NAME.X and NAME[X] are one value of it.
func (e *envCode) used(name string, end, depth int) bool {
	if depth >= envDepth || name == "process.env" || name == "os.environ" {
		return false
	}
	names := []string{name}
	if base, _, field := bytes.Cut([]byte(name), []byte(".")); field && string(base) != "this" && string(base) != "self" {
		names = append(names, string(base))
	}
	stop := min(len(e.data), end+envReach)
	for _, name := range names {
		for from := end; from < stop; {
			i := bytes.Index(e.data[from:stop], []byte(name))
			if i < 0 {
				break
			}
			at := from + i
			from = at + len(name)
			if at > 0 && (wordByte(e.data[at-1]) || e.data[at-1] == '.' && (at < 3 || e.data[at-2] != '.')) || from < len(e.data) && wordByte(e.data[from]) {
				continue
			}
			rest := e.data[from:min(len(e.data), from+120)]
			next := bytes.TrimLeft(rest, " \t")
			if len(next) > 0 {
				switch {
				case next[0] == '[', next[0] == '=' && !bytes.HasPrefix(next, []byte("==")), next[0] == ':', next[0] == '\'' || next[0] == '"':
					continue
				case next[0] == '.' && !methods.Match(next), next[0] == '?' && bytes.HasPrefix(next, []byte("?.")):
					continue
				}
			}
			before := e.data[max(0, at-200):at]
			if untaken.Match(before) || member.Match(before) && !loops.Match(before) {
				continue
			}
			if e.leaves(at, from, depth+1) {
				return true
			}
		}
	}
	return false
}
