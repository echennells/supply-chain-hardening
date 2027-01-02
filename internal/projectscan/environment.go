//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"regexp"
	"strings"
)

// A list of the ways to send all environment variables away always misses some.
// So the rule starts from every place that takes all of them near a network call,
// and lets it go only if the code takes single values, hands them to a program
// that it starts, or to a function that the scan does not follow.

const (
	envReach = 1500     // bytes that belong to one piece of code
	envWork  = 32 << 20 // for the whole scan: looking at more than this takes too long
	envDepth = 4        // from one variable to the next
)

var (
	allEnv = regexp.MustCompile(`\bprocess(?:\.env\b|\[['"]env['"]\])|\b(?:os\.)?environ\b|\bos\.Environ\(\)|\b(?:std::)?env::vars(?:_os)?\(\)`)
	barePy = regexp.MustCompile(`(?m)^[ \t]*from os import [^\n]*\benviron\b`)
	// const { env } = process, and the same as an import, also with a name of its own.
	bareJS = regexp.MustCompile(`[{,]\s*env\s*(?:(?::|as\s)\s*([A-Za-z_$][\w$]*)\s*)?(?:,[^{}]*)?\}\s*(?:=\s*(?:process\b|require\(\s*['"](?:node:)?process['"])|from\s*['"](?:node:)?process['"])`)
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

	sending = regexp.MustCompile(`(?i)\bpost\s*\(|\bhttp\.(?:post|get|NewRequest|client)|\bfetch\s*\(|\b(?:requests|httpx|axios|got|needle|superagent|request|undici)\.(?:get|post|put|patch|request|session|client)|\b(?:axios|got|request)\s*\(|urlopen\s*\(|https?['"]?\s*\)?\.(?:request|get)\s*\(|` +
		`\bHTTPS?Connection\b|\bClientSession\b|\b_?(?:client|session|conn|agent|api|http|s|c)\.(?:post|put|patch|request|send)\w*\s*\(|\bsendBeacon\b|\bXMLHttpRequest\b|\bWebSocket\s*\(|\bnet(?:['"]\))?\.(?:Dial|connect|createConnection|Socket)|\bsocket\.(?:socket|create_connection)|\bdns\.(?:resolve|lookup)|\$\.(?:post|ajax)|reqwest|\bureq::|\bcurl\b`)
	assigned = regexp.MustCompile(`(?:^|[^\w$.)\]])([A-Za-z_$][\w$.]*)(?:\[[^\[\]\n]*\])*(?:\s*,\s*(?:_|err|ok))?\s*(?::(?:[\w. \t|&{}:?'"]|<[^=;\n]*>|\[[^=;\n]*\])+)?\s*[:+]?=\s*(?:[^=>\s;(){}\[\]'"\x60]|'[^'\n]*'|"[^"\n]*"|[ \t])*$`)

	programs    = regexp.MustCompile(`(?i)^(?:\w*spawn\w*|exec\w*|fork\w*|run\w*|popen\w*|call|check_call|check_output|getoutput|create_subprocess\w*|command\w*|cmd|envs?|start\w*|launch\w*|system|shell|\$)$`)
	senders     = regexp.MustCompile(`(?i)^(?:post\w*|put|patch|get|request\w*|fetch\w*|axios|got|needle|superagent|urlopen|NewRequest\w*|send\w*|write|end|json|form|body|query|ajax|publish)$`)
	serializers = regexp.MustCompile(`^(?:stringify|dumps|str|repr|String|Sprint\w*|Join|format!?|urlencode|Marshal\w*|Encode|WriteString|URLSearchParams|btoa|b64encode|encodeURIComponent)$`)
	keepers     = regexp.MustCompile(`(?i)^(?:log|f?print\w*|info|debug|warn|warning|error|writeFile\w*|if|while|switch|expect|assert\w*)$`)
	blocks      = regexp.MustCompile(`(?:=>|[);}]|\b(?:else|try|do|finally|loop|unsafe|async|move))\s*$|^\s*$`)
	headed      = regexp.MustCompile(`\b(?:func|function|fn|if|for|switch|while|match|impl)\b[^{\n;$]*$`) // if x {
	methods     = regexp.MustCompile(`^\.(?:items|values|copy|keys|map|flatMap|filter|forEach|reduce|join|iter|into_iter|entries|toString|encode|collect)\(`)
	pyText      = regexp.MustCompile(`\b[rR]?[fF][rR]?(?:"""(?:[^"]|"[^"])*|'''(?:[^']|'[^'])*|"[^"\n]*|'[^'\n]*)$`) // f"{os.environ}
	typeBefore  = regexp.MustCompile(`[&*\w.\[\]]+(?:\{\})?$`)                                                       // map[string]any{
	definition  = regexp.MustCompile(`\bdef\s+\w+\s*$`)
	lambda      = regexp.MustCompile(`\blambda\b[^:\n]*$`)
	returned    = regexp.MustCompile(`(?:\breturn|=>)\s*$`)
	function    = regexp.MustCompile(`\b(?:def|function|func(?:\s*\([^()\n]*\))?|fn)\s+(\w+)|([\w$]+)\s*=\s*(?:async\s*)?\([^()\n]*\)\s*=>`)
	collector   = regexp.MustCompile(`([A-Za-z_$][\w$.]*)\.(?:append|update|extend|insert|push|unshift|[sS]et\w*|[aA]dd\w*)\s*$`)
	first       = regexp.MustCompile(`^\s*([A-Za-z_$][\w$.]*)\s*,`)
	curls       = regexp.MustCompile(`\b(?:curl|wget)\b`)
	eachOf      = regexp.MustCompile(`^[\s)]*\.(?:forEach|map|flatMap|filter|reduce)\(`)
)

type envCode struct {
	*scanner
	data   []byte
	seen   map[int]int // places that were looked at, with the variables before them
	python bool        // f(NAME=value) gives a value to a call
	js     bool
}

// over counts the work, about a tenth of a microsecond each, and tells whether
// it is too much.
func (e *envCode) over(work int) bool {
	e.envWork += work
	return e.envWork > envWork || e.done()
}

func (s *scanner) environment(name string, data []byte) {
	e, bare, asked := envCode{scanner: s, data: data, seen: make(map[int]int)}, false, false
	words := []string{"process.env", "process['env']", `process["env"]`, "nviron", "env::vars"}
	fixed := len(words)
	for _, sign := range []string{"} = process", "}=process", "'process'", `"process"`, "node:process"} {
		if !bytes.Contains(data, []byte(sign)) {
			continue
		}
		if m := bareJS.FindSubmatch(data); m != nil {
			words = append(words, "env")
			if len(m[1]) > 0 {
				words[fixed] = string(m[1])
			}
		}
		break
	}
	for i, word := range words {
		clear := 0 // no network call before this place
		for next := 0; ; {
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
			} else if !e.whole(at, end) {
				continue
			}
			e.js, e.python = i < 3 || i == fixed, i == 3 && data[end-1] == 'n' // os.Environ() ends with a bracket
			if e.python && data[at] == 'e' {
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
			if e.over(300) || e.taken(at, end) && e.sent(place{at, end}) {
				if !s.done() {
					s.add(Review, "environment-upload", name, lineOf(data, at), "This code takes all environment variables near a network call. They often hold keys and passwords. Check what it sends.")
				}
				return
			}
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
	if n := len(before); n > 0 && len(after) > 0 && before[n-1] == after[0] && (after[0] == '\'' || after[0] == '"') {
		return false // only its name, as in patch("os.environ", ...)
	}
	line := before[bytes.LastIndexByte(before, '\n')+1:]
	text := bytes.TrimLeft(line, " \t")
	if bytes.HasPrefix(text, []byte("//")) || e.python && bytes.HasPrefix(text, []byte("#")) ||
		!e.python && bytes.HasPrefix(text, []byte("*")) && !bytes.Contains(text, []byte("*/")) {
		return false // a comment
	}
	return restOf.Match(before) || !untaken.Match(before) && (!member.Match(before) || loops.Match(before))
}

// A place is where the value stands, or a variable that got it.
type place struct{ at, end int }

// sent follows the value from one variable to the next.
func (e *envCode) sent(from place) bool {
	places := []place{from}
	e.seen[from.at] = 0
	for depth := 1; len(places) > 0; depth++ {
		var next []place
		for _, p := range places {
			leaves, name := e.leaves(p.at, p.end)
			if leaves {
				return true
			}
			if depth <= envDepth {
				next = e.uses(next, name, p.end, depth)
			}
		}
		places = next
	}
	return false
}

// leaves tells whether the value at this place goes into a call that sends
// something or makes a text of it, or into a loop. Otherwise it names the
// variable that gets the value, or the function that returns it.
func (e *envCode) leaves(at, end int) (bool, string) {
	low := max(0, at-envReach)
	written, loop := false, false
	for from := at; ; {
		if e.over(1000 + from - low) {
			return true, ""
		}
		before := e.data[max(low, from-200):from]
		if m := restOf.FindSubmatch(before); m != nil {
			return false, string(m[1])
		}
		open, name := e.opening(low, from)
		if loops.Match(before) {
			loop = true
		} else if m := assigned.FindSubmatch(before); m != nil && (!e.python || open < 0 || e.data[open] != '(' || lambda.Match(before) || definition.Match(e.data[low:open])) {
			return written, string(m[1])
		}
		if open < 0 {
			name := ""
			if m := function.FindAllSubmatch(e.data[low:from], -1); m != nil && returned.Match(before) { // its callers get the value
				name = string(m[len(m)-1][1]) + string(m[len(m)-1][2])
			}
			return loop || written || eachOf.Match(e.data[end:min(len(e.data), end+100)]), name
		}
		if e.data[open] != '(' { // an object, a list or a block
			if name != "$" && programs.MatchString(name) {
				return false, ""
			}
		} else if m := collector.FindSubmatch(e.data[max(low, open-120):open]); m != nil { // data.append(
			return written, string(m[1])
		} else if len(name) > 1 {
			name = strings.TrimLeft(name, "$")
		}
		if e.data[open] == '(' {
			switch {
			case from == at && name == "get" && len(bytes.TrimSpace(e.data[open+1:at])) == 0:
				return false, "" // _.get(process.env, 'NAME')
			case name == "assign" && first.Match(e.data[open+1:from]): // Object.assign(data, process.env)
				return written, string(first.FindSubmatch(e.data[open+1 : from])[1])
			case senders.MatchString(name):
				return true, ""
			case programs.MatchString(name): // as its variables, or as a text for curl
				return written && curls.Match(e.data[open:min(len(e.data), end+300)]), ""
			case keepers.MatchString(name):
				return false, ""
			case serializers.MatchString(name):
				written = true
			}
		}
		if c := e.data[low:open]; e.data[open] == '{' && len(c) > 0 {
			text := -1
			if c[len(c)-1] == '$' {
				text = bytes.LastIndexByte(c, '`')
			} else if at := pyText.FindIndex(c); e.python && at != nil {
				text = at[0]
			} else if at := typeBefore.FindIndex(c[max(0, len(c)-200):]); at != nil {
				from = low + max(0, len(c)-200) + at[0]
				continue
			}
			if text >= 0 {
				from, written = low+text, true
				continue
			}
		}
		from = open
		for from > low && (wordByte(e.data[from-1]) || e.data[from-1] == '.' || e.data[from-1] == ':') && e.data[open] == '(' {
			from--
		}
	}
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
		before := e.data[max(0, i-160):i]
		if c == '{' && !bytes.HasSuffix(before, []byte("interface{}")) && (blocks.Match(before) || !e.python && headed.Match(before)) {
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

// whole tells whether the name at this place stands for all of the value, and not
// for a part of another name or for one value of it, as NAME.X and NAME[X] do.
func (e *envCode) whole(at, end int) bool {
	if end < len(e.data) && wordByte(e.data[end]) || at > 0 && wordByte(e.data[at-1]) {
		return false
	}
	if before := e.data[max(0, at-5):at]; bytes.HasSuffix(before, []byte(".")) && !bytes.HasSuffix(before, []byte("..")) && !bytes.Equal(before, []byte("this.")) && !bytes.Equal(before, []byte("self.")) {
		return false
	}
	next := bytes.TrimLeft(e.data[end:min(len(e.data), end+120)], " \t")
	if len(next) == 0 {
		return true
	}
	switch next[0] {
	case '[', ':', '\'', '"':
		return false
	case '=':
		return bytes.HasPrefix(next, []byte("=="))
	case '.':
		return methods.Match(next)
	case '?':
		return !bytes.HasPrefix(next, []byte("?."))
	}
	return true
}

// uses adds the places behind end where the name stands for all of the value.
func (e *envCode) uses(places []place, name string, end, depth int) []place {
	switch name {
	case "", "process.env", "os.environ", "this", "self": // self.addCleanup(f, os.environ.copy())
		return places
	}
	names := []string{name}
	if base, _, field := strings.Cut(name, "."); field && base != "this" && base != "self" {
		names = append(names, base)
	}
	stop := min(len(e.data), end+envReach)
	for _, name := range names {
		for from := end; from < stop && !e.over(2); {
			at := bytes.Index(e.data[from:stop], []byte(name))
			if at < 0 {
				break
			}
			at += from
			from = at + len(name)
			if before, ok := e.seen[at]; ok && before <= depth || !e.whole(at, from) {
				continue
			}
			e.seen[at] = depth
			e.envWork += 300
			before := e.data[max(0, at-200):at]
			if untaken.Match(before) || member.Match(before) && !loops.Match(before) {
				continue
			}
			places = append(places, place{at, from})
		}
	}
	return places
}
