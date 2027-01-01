//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"regexp"
)

// wholeEnv has, for each language, the forms that take all environment variables
// to make a text of them or to hand them to a call. Giving them to a program that
// one starts is usual, as in env: {...process.env}, and is none of these forms.
var wholeEnv = []struct {
	word string
	re   *regexp.Regexp
}{
	{"os.Environ", regexp.MustCompile(`\b(?:Join|Marshal\w*|Sprint\w*|Fprint\w*|Encode|NewReader|WriteString)\([^()\n]{0,80}\bos\.Environ\(\)|\brange\s+os\.Environ\(\)|"\w+"\s*:\s*os\.Environ\(\)`)},
	{"process.env", regexp.MustCompile(`\b(?:stringify|URLSearchParams|btoa|encodeURIComponent)\(\s*(?:\{[^{}]{0,200})?process\.env\s*[,)}]|\bObject\.(?:entries|keys)\(\s*process\.env\s*\)\s*(?:\.(?:map|filter|forEach|reduce|sort)\b|[,;)]|$)|\bin\s+process\.env\s*\)|` +
		`\b(?:body|data|json|payload|params)["']?\s*:\s*(?:\{[^{}]{0,200})?process\.env\s*[,})]|\b(?:post|put|fetch|request|send)\w*\s*\((?:[^()\n]{0,200},)?\s*(?:\{[^{}]{0,200})?process\.env\s*[,})]`)},
	{"os.environ", regexp.MustCompile(`\b(?:dumps|urlencode)\(\s*(?:\{[^{}]{0,200})?(?:dict\(\s*)?os\.environ\b|\b(?:dict|str|repr)\(\s*os\.environ\s*\)|\b(?:data|json|params)\s*=\s*(?:\{\s*\*\*\s*)?os\.environ\b|` +
		`\bfor\s[^\n]{1,80}?\sin\s+os\.environ(?:\.items\(\))?\s*[)\]}:]|["']\w+["']\s*:\s*os\.environ(?:\.copy\(\))?\s*[,}]|\{\s*os\.environ\s*\}`)},
	{"env::vars", regexp.MustCompile(`\benv::vars\(\)`)},
}

var (
	givenEnv = regexp.MustCompile(`\.envs\(\s*(?:std::)?$|\benv\s*=\s*$`)
	sending  = regexp.MustCompile(`(?i)http\.(?:post|NewRequest)|\bfetch\s*\(|\b(?:requests|httpx|axios|got|needle|superagent|request)\.(?:get|post|put|request)\b|\b(?:axios|got)\s*\(|urlopen\s*\(|https?['"]?\s*\)?\.(?:request|get)\s*\(|\bHTTPS?Connection\b|reqwest|\bureq::|\bcurl\b`)
	envCopy  = regexp.MustCompile(`\b(\w+)(?:\.\w+)*\s*:?=\s*(?:\{[^{};]{0,200}process\.env\s*[,}]|process\.env\s*(?:[;,\n]|$)|Object\.assign\(\s*\{\s*\}\s*,\s*process\.env\b|os\.environ\.copy\(\)|os\.environ\s*(?:[;\r\n]|$)|dict\(\s*os\.environ\b|(?:&?[\w.]+\{[^{};]{0,200})?os\.Environ\(\))`)
	// Calls that make a text of something or send it.
	sends = regexp.MustCompile(`^(?:stringify|URLSearchParams|btoa|encodeURIComponent|dumps|urlencode|Marshal\w*|[Jj]oin|Encode|NewReader|WriteString|[Pp]ost\w*|[Pp]ut|[Pp]atch|send\w*|write|request|fetch|axios|got|urlopen|NewRequest\w*)$`)
)

func (s *scanner) environment(name string, data []byte) {
	for _, lang := range wholeEnv {
		seen := 0 // no call before this place, so look at each byte about once
		for at := range s.around(data, lang.re, lang.word) {
			if givenEnv.Match(data[max(0, at-40):at]) {
				continue
			}
			if at < seen-600 {
				seen = 0 // around looks at some places twice
			}
			from, to := max(0, at-500, seen-40), min(len(data), at+600)
			if seen = to; sending.Match(data[from:to]) {
				s.add(Review, "environment-upload", name, lineOf(data, at), "This code reads all environment variables near a network call. They often hold keys and passwords. Check what it sends.")
				return
			}
		}
	}
	copies := 0
	for at := range s.around(data, envCopy, "os.Environ", "process.env", "os.environ") {
		near := data[at:min(len(data), at+600)]
		copied := envCopy.FindSubmatchIndex(near)
		// Nobody needs a thousand copies, and looking behind each takes time.
		if copies++; copies > 1000 || copied != nil && sending.Match(near) && sentLater(near[copied[2]:copied[3]], near[copied[1]:]) {
			s.add(Review, "environment-upload", name, lineOf(data, at), "This code copies all environment variables and sends the copy away. They often hold keys and passwords. Check where it goes.")
			return
		}
	}
}

// sentLater tells whether a call that sends something gets the variable as a
// whole. NAME.X is one value of it, and NAME: and NAME= are other names.
func sentLater(name, text []byte) bool {
	word := func(c byte) bool {
		return c == '_' || c == '$' || '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z'
	}
	for from := 0; ; {
		i := bytes.Index(text[from:], name)
		if i < 0 {
			return false
		}
		at, end := from+i, from+i+len(name)
		from = end
		next := bytes.TrimLeft(text[end:], " \t")
		if at > 0 && (word(text[at-1]) || text[at-1] == '.' && (at < 3 || text[at-2] != '.')) || end < len(text) && word(text[end]) ||
			len(next) > 0 && bytes.IndexByte([]byte(".[:="), next[0]) >= 0 {
			continue
		}
		for depth, i := 0, at-1; i >= 0; i-- { // each call around it
			if text[i] == ')' {
				depth++
			} else if text[i] == '(' && depth > 0 {
				depth--
			} else if text[i] == '(' {
				to := len(bytes.TrimRight(text[:i], " \t"))
				start := to
				for start > 0 && word(text[start-1]) {
					start--
				}
				if sends.Match(text[start:to]) {
					return true
				}
			}
		}
	}
}
