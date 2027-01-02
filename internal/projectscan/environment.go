//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"regexp"
	"slices"
)

// A list of the ways to send all environment variables away always misses some.
// So each place that takes all of them near a network call is named, unless it
// shows what it does with them: it gives them to a program that it starts, prints
// them, hands them to a function of its own, or uses single ones. A text of them
// is good for none of that but printing, so it is always named. Code that the scan
// does not understand is named too.

const (
	envReach = 1500     // bytes that belong to one piece of code
	envWork  = 32 << 20 // for the whole scan: looking at more than this takes too long
	envDepth = 4        // from one variable to the next
)

var (
	allEnv = regexp.MustCompile(`\bprocess(?:\.env\b|\[['"]env['"]\])|\bos(?:['"]\))?\.environ\b|\bos\.Environ\(\)|\b(?:std::)?env::vars(?:_os)?\(\)`)
	// The same under a name of its own: const { env } = process.
	bareJS = regexp.MustCompile(`[{,]\s*(env)\s*(?:(?::|as\s)\s*([A-Za-z_$][\w$]*)\s*)?(?:,[^{}]*)?\}\s*(?:=\s*(?:process\b|require\(\s*['"](?:node:)?process['"])|from\s*['"](?:node:)?process['"])`)
	barePy = regexp.MustCompile(`(?m)^[ \t]*from os import [^\n]*\b(environ)\b(?:[ \t]+as[ \t]+(\w+))?`)
	// Behind the variables: one of them is taken, or they are set.
	oneJS  = regexp.MustCompile(`^\s*!?\s*(?:\[|\?[^?]|\.[^.]|=[^=>]|&&)`)
	castJS = regexp.MustCompile(`^\s+as\s+[^\n()]{1,80}\)`) // (process.env as any).X
	onePy  = regexp.MustCompile(`^\s*(?:\[|=[^=]|\.)|^/`)   // os.environ/NAME is a text
	allPy  = regexp.MustCompile(`^\s*\.(?:items|copy|values|keys|__\w+__)\(`)
	// Before them: they are changed or only looked at.
	untaken = regexp.MustCompile(`(?:(?:^|[;{}\n])\s*Object\.assign\(|\bpatch\.dict\(|\b(?:set|del)attr\(|\b_\.get\(|(?:\b(?:const|let|var)\s*|[(;\n]\s*)\{[^{}]*\}\s*=)\s*$`)
	looking = regexp.MustCompile(`(?:\blen\(|\btypeof\s|!)\s*$`)
	restOf  = regexp.MustCompile(`\.\.\.([\w$.]+)\s*\}\s*=\s*$`) // const { A, ...rest } =
	loops   = regexp.MustCompile(`\bfor\b[^\n;]{1,200}\b(?:in|of)\s*(?:[\w.]+\(\s*)*$|\brange\s*$`)
	// In code, only these words can stand right before a value. Others are prose.
	wordy   = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z]+) $`)
	keyword = regexp.MustCompile(`^(?:return|of|in|await|yield|new|else|elif|case|do|void|throw|and|or|not|if|is|while|for|lambda|assert|from|print|exec|with|raise|range|go|defer|match|mut|ref|move|as|default|extends|instanceof|typeof|delete|del|echo)$`)
	member  = regexp.MustCompile(`\bin\s*$`)

	sending = regexp.MustCompile(`(?i)\bpost\s*\(|\bhttp\.(?:post|get|NewRequest|client)|\bfetch\s*\(|\b(?:requests|httpx|axios|got|needle|superagent|request|undici)\.(?:get|post|put|patch|request|session|client)|\b(?:axios|got|request)\s*\(|urlopen\s*\(|https?['"]?\s*\)?\.(?:request|get)\s*\(|` +
		`\bHTTPS?Connection\b|\bClientSession\b|\b_?(?:client|session|conn|agent|api|http|s|c)\.(?:post|put|patch|request|send)\w*\s*\(|\bsendBeacon\b|\bXMLHttpRequest\b|\bWebSocket\s*\(|\bnet(?:['"]\))?\.(?:Dial|connect|createConnection|Socket)|\bsocket\.(?:socket|create_connection)|\bdns(?:['"]\))?\.(?:resolve|lookup)|\$\.(?:post|ajax)|reqwest|\bureq::|\b(?:curl|wget)\b`)
	assigned   = regexp.MustCompile(`(?:^|[^\w$.)\]])([A-Za-z_$][\w$.]*)(?:\[[^\[\]\n]*\])*(?:\s*,\s*(?:_|err|ok))?\s*(?::(?:[\w. \t|&{}:?'"]|<[^=;\n]*>|\[[^=;\n]*\])+)?\s*[:+]?=\s*(?:[^=>\s;(){}\[\]'"\x60]|'[^'\n]*'|"[^"\n]*"|[ \t])*$`)
	collector  = regexp.MustCompile(`([A-Za-z_$][\w$.]*)\.(?:append|update|extend|insert|push|unshift|[sS]et|[aA]dd)\s*$`)
	oneLine    = regexp.MustCompile(`^\s*(?:if|elif|else|for|while|with|try|except|finally)\b[^\n]*:\s`) // if x: a = b
	lambda     = regexp.MustCompile(`\blambda\b[^:\n]*$`)
	definition = regexp.MustCompile(`\bdef\s+\w+\s*$`)

	programs = regexp.MustCompile(`(?i)^(?:\w*spawn\w*|exec\w*|fork\w*|run\w*|popen\w*|call|check_call|check_output|getoutput|create_subprocess\w*|command\w*|cmd|envs?|start\w*|launch\w*|system|shell)$`)
	curls    = regexp.MustCompile(`\b(?:curl|wget)\b`) // a program that sends its arguments
	itsEnv   = regexp.MustCompile(`(?i)\benv\w*['"]?\s*[:=]\s*$`)
	cmdEnv   = regexp.MustCompile(`(?i)(?:cmd|command)\.Env$`) // in Go
	onlyEnv  = regexp.MustCompile(`[{,]\s*$`)                  // { env }
	senders  = regexp.MustCompile(`(?i)^\$?(?:post\w*|put|patch|get|request\w*|fetch\w*|axios|got|needle|superagent|urlopen|NewRequest\w*|send\w*|write|end|json|form|body|query|ajax|publish|emit|WebSocket|connect|createConnection|lookup|resolve\d|do|set_?body|(?:set|add|put)_?(?:request)?_?headers?|(?:add|write)_?field)$`)
	keepers  = regexp.MustCompile(`(?i)^(?:log|print\w*|info|debug|warn|warning|error|if|while|switch|expect|assert\w*)$`)
	// These give the same variables back, and those make a text of them.
	passing = regexp.MustCompile(`^(?:|dict|list|sorted|bytes?|deepcopy|merge|extend|append|concat|entries|keys|values|from|collect|for|return)$`)
	writing = regexp.MustCompile(`^(?:stringify|dumps?|str|repr|String|Sprint\w*|Fprint\w*|[jJ]oin|format|url_?encode|Marshal\w*|[eE]ncode\w*|WriteString|URLSearchParams|btoa|b64encode|hexlify|quote\w*|inspect)$`)
	glued   = regexp.MustCompile(`(?:[^+]\+|\$\{|\b[rR]?[fF](?:"[^"\n]*|'[^'\n]*)\{|(?:"[^"\n(]*"|'[^'\n(]*')\s*%\s*\(?)\s*$`)
	glue    = regexp.MustCompile(`^\s*\+[^+=]`)
	textual = regexp.MustCompile(`^(?:join|toString|__str__|__repr__)$`)
	walking = regexp.MustCompile(`^(?:map|flatMap|reduce)$`)
	again   = regexp.MustCompile(`^(?:fromEntries|assign)$`) // these make an object of the pieces
	// Behind a name: one value, the size, a change, or a part of a list.
	single = regexp.MustCompile(`^(?:\.(?:get|pop|has|hasOwnProperty)\(|\??\.[A-Za-z_$][\w$]*(?:[^\w$(]|$)|(?:\?\.)?\[\s*['"\x60A-Z])`)
	size   = regexp.MustCompile(`^\??\.(?:length|size)\b`)
	change = regexp.MustCompile(`^\.(?:get|pop|has|hasOwnProperty|setdefault|update|delete|set|clear|append|push|unshift|extend|insert|add|remove|sort)\(`)
	part   = regexp.MustCompile(`^\[[^\]\n'"?]*:`)
	call   = regexp.MustCompile(`^\.\w+\(`)
	blocks = regexp.MustCompile(`(?:=>|[);}]|\b(?:else|try|do|finally|loop|unsafe|async|move))\s*$|^\s*$`)
	listed = regexp.MustCompile(`^\.(?:items|values|copy|keys|map|flatMap|filter|forEach|reduce|join|iter|into_iter|entries|toString|encode|collect)\(`)
)

type envCode struct {
	*scanner
	data       []byte
	mark       string      // of a comment
	seen       map[int]int // places that were looked at, with the variables before them
	js, python bool        // in Python, f(NAME=value) gives a value to a call
	programs   bool        // Go code that starts programs, x.Env = value
}

// over counts the work, about a tenth of a microsecond each, and tells whether
// it is too much.
func (e *envCode) over(work int) bool {
	e.envWork += work
	return e.envWork > envWork || e.done()
}

func (s *scanner) environment(name string, data []byte) {
	e := envCode{scanner: s, data: data, mark: commentMark(name), seen: make(map[int]int), programs: bytes.Contains(data, []byte("exec"))}
	words := []string{"process.env", "process['env']", `process["env"]`, ".environ", "env::vars", "os.Environ("}
	fixed := len(words)
	start := make([]int, fixed, fixed+2)
	bare := func(re *regexp.Regexp, signs ...string) {
		if !slices.ContainsFunc(signs, func(sign string) bool { return bytes.Contains(data, []byte(sign)) }) {
			return
		}
		for _, m := range re.FindAllSubmatchIndex(data, 8) {
			own := data[m[2]:m[3]]
			if m[4] >= 0 {
				own = data[m[4]:m[5]]
			}
			if !slices.Contains(words, string(own)) {
				words, start = append(words, string(own)), append(start, m[1])
			}
		}
	}
	bare(bareJS, "} = process", "}=process", "'process'", `"process"`, "node:process")
	js := len(words)
	bare(barePy, "from os import ")
	for i, word := range words {
		e.js, e.python = i < 3 || i >= fixed && i < js, i == 3 || i >= js
		clear := 0 // no network call before this place
		for next := start[i]; ; {
			at := bytes.Index(data[next:], []byte(word))
			if at < 0 || s.done() {
				break
			}
			at += next
			end := at + len(word)
			next = end
			if i < fixed {
				from := max(0, at-8)
				m := allEnv.FindIndex(data[from:min(len(data), end+8)])
				if m == nil {
					continue
				}
				at, end = from+m[0], from+m[1]
			} else if !e.whole(at, end, true) {
				continue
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
			if clear >= near || !e.taken(at, end) || e.harmless(place{at, end, false}) {
				continue
			}
			if !s.done() {
				s.add(Review, "environment-upload", name, lineOf(data, at), "This code takes all environment variables near a network call. They often hold keys and passwords. Check what it sends.")
			}
			return
		}
	}
}

// taken tells whether the code at this place takes all variables at once.
func (e *envCode) taken(at, end int) bool {
	before, after := e.data[max(0, at-300):at], e.data[end:min(len(e.data), end+120)]
	if e.js && len(before) > 0 && before[len(before)-1] == '(' && (len(before) < 2 || !wordByte(before[len(before)-2])) {
		after = after[len(castJS.Find(after)):]
	}
	if e.js && oneJS.Match(after) || e.python && onePy.Match(after) && !allPy.Match(after) {
		return false
	}
	if n := len(before); n > 0 && len(after) > 0 && before[n-1] == after[0] && bytes.IndexByte([]byte("'\"`"), after[0]) >= 0 {
		return false // only its name, as in patch("os.environ", ...)
	}
	if e.over(300) {
		return true // too many places to look at each
	}
	text := bytes.TrimLeft(before[bytes.LastIndexByte(before, '\n')+1:], " \t")
	if bytes.HasPrefix(text, []byte("//")) || e.mark == "#" && bytes.HasPrefix(text, []byte("#")) ||
		!e.python && bytes.HasPrefix(text, []byte("*")) && !bytes.Contains(text, []byte("*/")) {
		return false // a comment
	}
	if m := wordy.FindSubmatch(before); m != nil && !keyword.Match(m[1]) {
		return false
	}
	return restOf.Match(before) || !untaken.Match(before) && !looking.Match(before) && (!member.Match(before) || loop(before))
}

// loop tells whether a loop over the value starts here. In "for x in y if x in
// VALUE" it is over something else.
func loop(before []byte) bool {
	return loops.Match(before[bytes.LastIndex(before, []byte(" if "))+1:])
}

// A place is where the value stands, or a variable that got it.
type place struct {
	at, end int
	own     bool // what a function of the project made of it
}

// harmless follows the value from one variable to the next. It needs to see what
// happens to the value at each place: if it loses track, the value counts as sent.
func (e *envCode) harmless(from place) bool {
	safe := false
	places := []place{from}
	e.seen[from.at] = 0
	for depth := 1; len(places) > 0; depth++ {
		var next []place
		for _, p := range places {
			stays, name := e.stays(p)
			if !stays && (name == "" || depth > envDepth) {
				return false
			}
			safe = safe || stays
			if name != "" && depth <= envDepth {
				var one bool
				next, one = e.uses(next, name, place{p.at, p.end, stays}, depth)
				safe = safe || one
			}
		}
		places = next
	}
	return safe && !e.over(0)
}

// stays looks at the calls around the value, from the inside to the outside, and
// tells whether the value stays here. If a variable gets it, it returns the name.
func (e *envCode) stays(p place) (bool, string) {
	low := max(0, p.at-envReach)
	own, env, pieces, text := p.own, false, false, !p.own && glue.Match(e.data[p.end:min(len(e.data), p.end+40)])
	walked, written := e.methods(p.end)
	for from, level := p.at, 0; ; level++ {
		if e.over(1000 + from - low) {
			return false, ""
		}
		before := e.data[max(low, from-200):from]
		if m := restOf.FindSubmatch(before); m != nil {
			return false, string(m[1])
		}
		text = text || !own && (level == written || glued.Match(before))
		pieces = pieces || !own && level == walked
		open, name := e.opening(low, from)
		if loop(before) && (open < 0 || !e.python && e.data[open] == '{') {
			return false, "" // one by one
		}
		if e.python {
			line := before[bytes.LastIndexByte(before, '\n')+1:]
			before = line[len(oneLine.Find(line)):]
		}
		if m := assigned.FindSubmatch(before); m != nil && (!e.python || open < 0 || e.data[open] != '(' || lambda.Match(before) || definition.Match(e.data[low:open])) {
			if bytes.HasSuffix(m[1], []byte(".Env")) && (e.programs || cmdEnv.Match(m[1])) {
				return true, string(m[1])
			}
			if text || pieces || !env && e.curl(from, p.at) {
				return false, ""
			}
			return own, string(m[1])
		}
		env = env || itsEnv.Match(before) || from == p.at && string(e.data[p.at:p.end]) == "env" && onlyEnv.Match(before) && (open < 0 || e.data[open] == '{')
		to := collector.FindSubmatch(e.data[max(low, open-120):max(low, open)]) // data.append(
		switch {
		case open < 0:
			return own, ""
		case programs.MatchString(name):
			return !text && (env || !curls.Match(e.data[open:min(len(e.data), p.end+300)])), ""
		case e.data[open] != '(': // an object, a list or a block
		case senders.MatchString(name):
			return false, ""
		case keepers.MatchString(name):
			return true, ""
		case to != nil && !text && !pieces:
			return own, string(to[1])
		case writing.MatchString(name):
			text = text || !own
		case again.MatchString(name):
			pieces = false
		case passing.MatchString(name) || bytes.HasSuffix(e.data[:open], []byte("Promise.resolve")):
		case text || pieces:
			return false, ""
		default:
			own = true
		}
		from = open
		if text := bytes.LastIndexByte(e.data[low:open], '`'); open > low && e.data[open-1] == '$' && text >= 0 {
			from = low + text // `text ${process.env}`
		}
		for from > low && (wordByte(e.data[from-1]) || e.data[from-1] == '.' || e.data[from-1] == ':') && e.data[open] == '(' {
			from--
		}
	}
}

// methods looks at the methods behind the value, as in Object.entries(VALUE).map(f)
// .join(). One goes through the variables, and one makes a text of them. It tells
// how many brackets around the value are closed before each, or -1.
func (e *envCode) methods(end int) (walked, written int) {
	walked, written = -1, -1
	level, depth := 0, 0
	for i, stop := end, min(len(e.data), end+600); i < stop; i++ {
		switch c := e.data[i]; c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				level, depth = level+1, 0
			}
		case ' ', '\t', '\r', '\n':
		case '.':
			if depth > 0 {
				continue
			}
			m := call.Find(e.data[i:min(len(e.data), i+120)])
			if m == nil {
				return
			}
			name := m[1 : len(m)-1]
			if textual.Match(name) {
				return walked, level
			}
			if walked < 0 && walking.Match(name) {
				walked = level
			}
			i += len(m) - 2
		default:
			if depth == 0 {
				return
			}
		}
	}
	return
}

// curl tells whether the statement up to this place names a program that sends
// its arguments.
func (e *envCode) curl(from, at int) bool {
	text := e.data[max(0, from-200):at]
	return curls.Match(text[bytes.LastIndexByte(text[:min(len(text), 200)], ';')+1:])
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
		if c == '{' && blocks.Match(before) {
			return -1, ""
		}
		to := len(before)
		if c == '(' {
			to = len(bytes.TrimRight(before, " \t!?"))
		}
		start := to
		for start > 0 && wordByte(before[start-1]) {
			start--
		}
		return i, string(before[start:to])
	}
	return -1, ""
}

// named tells whether this is the name, and not a part of another name.
func (e *envCode) named(at, end int) bool {
	if end < len(e.data) && wordByte(e.data[end]) || at > 0 && wordByte(e.data[at-1]) {
		return false
	}
	before := e.data[max(0, at-5):at]
	return !bytes.HasSuffix(before, []byte(".")) || bytes.HasSuffix(before, []byte("..")) || bytes.Equal(before, []byte("this.")) || bytes.Equal(before, []byte("self."))
}

// whole tells whether the name at this place stands for all of the value, and not
// for one value of it, as NAME.X and NAME[X] do. A field tells that the value is
// only a part of what the name stands for.
func (e *envCode) whole(at, end int, field bool) bool {
	if !e.named(at, end) {
		return false
	}
	next := bytes.TrimLeft(e.data[end:min(len(e.data), end+120)], " \t")
	if len(next) == 0 {
		return true
	}
	switch next[0] {
	case '\'', '"':
		return false
	case ':':
		return bytes.HasSuffix(bytes.TrimRight(e.data[max(0, at-20):at], " \t\n"), []byte("?")) // x ? NAME : y
	case '[':
		return part.Match(next)
	case '=':
		return bytes.HasPrefix(next, []byte("=="))
	case '.':
		return listed.Match(next) || !field && call.Match(next) && !change.Match(next)
	case '?':
		return !bytes.HasPrefix(next, []byte("?."))
	}
	return true
}

// uses adds the places behind this one where the name stands for all of the value, and
// tells whether the code takes a single value of it.
func (e *envCode) uses(places []place, name string, from place, depth int) ([]place, bool) {
	switch name {
	case "process.env", "os.environ", "this", "self": // self.addCleanup(f, os.environ.copy())
		return places, true
	}
	names := []string{name}
	if base, _, field := bytes.Cut([]byte(name), []byte(".")); field && string(base) != "this" && string(base) != "self" {
		names = append(names, string(base))
	}
	one := false
	stop := min(len(e.data), from.end+envReach)
	for i, name := range names {
		for next := from.end; next < stop && !e.over(2); {
			at := bytes.Index(e.data[next:stop], []byte(name))
			if at < 0 {
				break
			}
			at += next
			next = at + len(name)
			if before, ok := e.seen[at]; ok && before <= depth {
				one = true // a place that sends them ends the search
				continue
			}
			if !e.whole(at, next, i > 0) {
				after := e.data[next:min(len(e.data), next+80)]
				one = one || e.named(at, next) && e.data[max(0, at-1)] != '/' && single.Match(after) && !size.Match(after)
				continue
			}
			e.seen[at] = depth
			e.envWork += 300
			before := e.data[max(0, at-200):at]
			if looking.Match(before) {
				continue
			}
			if untaken.Match(before) || member.Match(before) && !loop(before) {
				one = true
				continue
			}
			places = append(places, place{at, next, from.own})
		}
	}
	return places, one
}
