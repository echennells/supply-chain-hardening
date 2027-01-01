//go:build linux || darwin || windows

package projectscan

import (
	"regexp"
	"slices"
	"strings"
)

var (
	// These do nothing but talk to another machine, or to this one.
	downloaders = []string{"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer"}
	// These have other uses too, so they count only with an address.
	otherLoaders = []string{"bitsadmin", "certutil", "msiexec", "mshta", "regsvr32"}
	talkers      = []string{"echo", "printf", "write-host", "write-output", "rem", "::"}

	// A quote can be left at the start: cmd knows only one of the two kinds.
	fullAddress = regexp.MustCompile(`(?i)^["']?(?:[-/][\w-]+[=:])?["']?([a-z][a-z0-9+.-]*)://(?:[^/\s"'@]*@)?(\[[^\]]*\]|\$\{[^}]*\}|[^/\s"':?#]*)`)
	// Without a scheme: a name or number with a path, and what can only be this machine.
	shortAddress = regexp.MustCompile(`(?i)^["']?((?:[a-z0-9-]+\.)+(?:[a-z]{2,}|[0-9]{1,3}))(?::[0-9]+)?/`)
	ownAddress   = regexp.MustCompile(`(?i)^["']?(?:(localhost|[0-9]+(?:\.[0-9]+){3}|\[[0-9a-f:]+\])(?:$|[:/?#])|([a-z0-9_-]+):[0-9]+(?:$|[/?#]))`)
	// An address in a variable. %{...} is a format of curl.
	inVariable = regexp.MustCompile(`^["']?(?:--?[\w-]+=)?["']?(?:\$[\w{(:]|%\w+%)`)
	// DownloadFile and its kin, and the others with their arguments in brackets.
	downloadCall = regexp.MustCompile(`(?i)\b(?:Download(?:File|String|Data)\w*|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\s*\(\s*\\?["']?(?:\$|(?:https?|ftp)://(?:[^/\s"'@]*@)?(\[[^\]]*\]|[^/\s"':?#]+))`)
)

// downloads reports whether a command line gets something from another machine
// with a tool made for that. What happens to it afterwards is not looked at: to
// follow a file through a shell, one would have to be a shell.
func downloads(line string) bool {
	for _, call := range downloadCall.FindAllStringSubmatch(line, -1) {
		if call[1] == "" || !thisMachine(call[1]) { // empty: the address is in a variable
			return true
		}
	}
	const nested = 2
	return fetches(line, false, nested) || strings.ContainsAny(line, "\\^'`$") && fetches(line, true, nested)
}

func fetches(line string, windows bool, nested int) bool {
	for _, command := range simpleCommands(line, windows) {
		// runs: a downloader is the program here. loose: it is a word of something
		// unknown, such as a function or { } of PowerShell, and can be one too.
		tool, runs, loose, named, own := false, false, false, false, false
		start, install, quotes := true, false, 0
		for _, w := range command.words {
			if w.redirect != 0 {
				continue
			}
			quotes += strings.Count(w.text, "'")
			name := program(w.text)
			if slices.Contains(talkers, name) || strings.HasPrefix(w.text, "#") {
				break // the rest is only printed, or a comment
			}
			if nested > 0 && strings.ContainsAny(w.text, " \t\n") && fetches(w.text, windows, nested-1) {
				return true
			}
			if at := fullAddress.FindStringSubmatch(w.text); at != nil {
				if here := strings.EqualFold(at[1], "file") || thisMachine(at[2]); !here && tool {
					return true
				} else if here {
					own = true
				}
			} else if at := ownAddress.FindStringSubmatch(w.text); at != nil && thisMachine(at[1]+at[2]) {
				own = true
			} else if at := shortAddress.FindStringSubmatch(w.text); at != nil && tool && runs && !thisMachine(at[1]) {
				return true
			}
			named = named || runs && !strings.HasPrefix(w.text, "-") || (runs || loose) && inVariable.MatchString(w.text)
			if slices.Contains(downloaders, name) {
				tool, runs = true, runs || start
				loose = loose || !install && !strings.ContainsAny(w.text, `/\`)
			}
			install = install || name == "install" || name == "add"
			tool = tool || slices.Contains(otherLoaders, name)
			_, launcher := launchers[name]
			start = start && (launcher || strings.HasPrefix(w.text, "-") || slices.Contains(shellWords, w.text) || assignment.MatchString(w.text) || amount.MatchString(w.text))
		}
		// For cmd a single quote is no quote. Half a pair shows that this command
		// was cut inside a text, so the address can be in the other part.
		if named && !own && (!windows || quotes%2 == 0) {
			return true
		}
	}
	return false
}

// thisMachine tells a host that is this machine or in its own network.
func thisMachine(host string) bool {
	host = strings.Trim(strings.ToLower(host), "[]")
	switch {
	case strings.HasSuffix(host, "-localhost}"): // ${HOST:-localhost}
		return true
	case strings.ContainsAny(host, "$%"): // a variable
		return false
	case strings.Contains(host, ":"):
		return host == "::1" || host == "::" || strings.HasPrefix(host, "fe80:") || strings.HasPrefix(host, "fd")
	case host == "0":
		return true
	case !strings.Contains(host, "."):
		// A name without a dot, but no address in one number.
		return host != "" && strings.Trim(host, "0123456789") != "" && !strings.HasPrefix(host, "0x")
	case strings.Trim(host, "0123456789.") == "":
		return privateIP.MatchString(host)
	}
	for _, end := range []string{".localhost", ".local", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(host, end) {
			return true
		}
	}
	return false
}
