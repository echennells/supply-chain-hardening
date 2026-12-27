package sources

import (
	"slices"
	"strings"
)

// Known are the sources that the person's own settings name, and the usual
// public one of the tools.
type Known struct {
	set       Set
	all       []address
	mirrorAll bool // Maven asks the person's own mirror, whatever a project names
}

type address struct{ scheme, host, path string }

// The public sources that the tools use without any setting. Gradle has none;
// these are the ones that it has a word for.
var usual = map[Set]string{
	JavaScript: "https://registry.npmjs.org https://registry.yarnpkg.com",
	Python:     "https://pypi.org/simple https://pypi.python.org/simple",
	Ruby:       "https://rubygems.org https://www.rubygems.org https://index.rubygems.org",
	PHP:        "https://repo.packagist.org https://packagist.org",
	Rust:       "https://index.crates.io https://github.com/rust-lang/crates.io-index",
	DotNet:     "https://api.nuget.org/v3/index.json https://www.nuget.org/api/v2 https://nuget.org/api/v2",
	Maven:      "https://repo.maven.apache.org/maven2 https://repo1.maven.org/maven2",
	Gradle: "https://repo.maven.apache.org/maven2 https://repo1.maven.org/maven2 https://plugins.gradle.org/m2 " +
		"https://dl.google.com/dl/android/maven2 https://maven.google.com",
}

// NewKnown knows the usual public source of a set of tools.
func NewKnown(set Set) *Known {
	k := &Known{set: set}
	k.Add(usual[set])
	return k
}

var (
	hostName = `[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?`
	inText   = lazy(`(?:([A-Za-z][A-Za-z0-9+.-]*):)?/{2}(?:[^/@\s"'<>]*@)?(` + hostName + `(?::[0-9]+)?)(/[^\s"'<>?#:,;)\]}\\]*)?`)
	comments = lazy(`(?m)^[ \t]*(?:[#;]|/{2}[ \t]).*$`)
	xmlNotes = lazy(`(?s)<!--.*?-->`)
	mirrorOf = lazy(`<mirrorOf>([^<]*)</mirrorOf>`)

	oneAddress = lazy(`^(?:(?:sparse|registry|git)\+)?([A-Za-z][A-Za-z0-9.-]*):/{2}(?:[^/@?#\\\s{}]*@)?(` + hostName + `)\.?(:[0-9]{1,5})?(/[^?#\\\s]*)?(?:[?#]\S*)?$`)
	sshAddress = lazy(`^[A-Za-z0-9._-]+@(` + hostName + `):([^\s]*)$`)
	filledUser = lazy(`^([\w.+-]+:/{2})(?:[^/@?#\\\s{}]|[#$]\{[^{}/\\?#]+\})*@`) // a login can have names in it
	filledIn   = lazy(`[$#]|%\w+%`)
	orElse     = lazy(`^\$\{\w+:?-(.*)\}$`)
	// What is clearly a folder on this computer: file:, a name that the tools
	// have for one, or a path without another colon.
	aFolder = lazy(`(?i)^(?:file:.*|(?:[a-z]:)?(?:[\\/](?:[^\\/:][^:]*)?|\.{1,2}(?:[\\/][^:]*)?)|[\w.@+*, -]+(?:[\\/][^:]*)?|(?:` +
		`~|\$(?:home|pwd)\b|\$\{(?:(?:project\.)?(?:basedir|baseuri)|(?:env|user)\.home|home|pwd|maven\.multimoduleprojectdirectory)\}|` +
		`\$\((?:msbuild\w*directory|solutiondir|projectdir|nugetpackageroot|home|userprofile)\)|%(?:home|userprofile|appdata|localappdata)%)[^:]*|` +
		`\$\(\[(?:system\.io\.path|msbuild)\]::\w*(?:path|directory|combine)\w*\((?:[^:%]|\]::)*)$`)
)

func normal(scheme, host, port, path string) address {
	scheme, host = lower(scheme), lower(host)
	if h, p, ok := strings.Cut(host, ":"); ok {
		host, port = h, ":"+p
	}
	if scheme == "https" && port == ":443" || scheme == "http" && port == ":80" {
		port = ""
	}
	path = strings.TrimSuffix(strings.TrimRight(path, "/"), "/packages.json")
	return address{scheme, host + port, path}
}

// Add takes up every address that stands in a text: one of the person's own
// settings files or variables. That is also the address of a login.
func (k *Known) Add(text string) {
	text = xmlNotes().ReplaceAllString(comments().ReplaceAllString(text, ""), "")
	for _, m := range inText().FindAllStringSubmatch(text, -1) {
		k.all = append(k.all, normal(m[1], m[2], "", m[3]))
	}
	for _, m := range mirrorOf().FindAllStringSubmatch(text, -1) {
		of := strings.FieldsFunc(m[1], func(r rune) bool { return r == ',' || r <= ' ' })
		k.mirrorAll = k.mirrorAll || !strings.Contains(m[1], "!") && (slices.Contains(of, "*") || slices.Contains(of, "external:*"))
	}
}

// AddHost takes up a host for which the person has a login.
func (k *Known) AddHost(host string) {
	k.all = append(k.all, normal("", host, "", ""))
}

// Verdict is what Known says about an address of a project.
type Verdict struct {
	Foreign bool   // the person's own settings do not name it
	Host    string // "" when the address is not an ordinary one
	Filled  bool   // a variable gives the host
	Open    bool   // without encryption
	Beside  bool   // they name another address on that host
}

// Judge compares an address that a project names. A folder on this computer is
// not foreign.
func (k *Known) Judge(s string) Verdict {
	if k.set == Maven && k.mirrorAll {
		return Verdict{}
	}
	s = filledUser().ReplaceAllString(strings.TrimSpace(s), "$1")
	var a address
	if len(s) > maxAddress {
		return Verdict{Foreign: true}
	} else if m := oneAddress().FindStringSubmatch(s); m != nil && len(m[2]) <= 253 {
		a = normal(m[1], m[2], m[3], m[4])
	} else if m := sshAddress().FindStringSubmatch(s); m != nil && len(m[1]) <= 253 {
		a = normal("ssh", m[1], "", "/"+m[2])
	} else {
		// npm and its relatives take packages from no folder in this way.
		if s == "" || k.set != JavaScript && aFolder().MatchString(s) {
			return Verdict{}
		}
		if m := orElse().FindStringSubmatch(s); m != nil {
			if v := k.Judge(m[1]); v.Host != "" {
				return v
			}
		}
		return Verdict{Foreign: true, Filled: filledIn().MatchString(s)}
	}
	if a.scheme == "file" {
		return Verdict{}
	}
	v := Verdict{Foreign: true, Host: a.host, Open: a.scheme == "http" || a.scheme == "git" || a.scheme == "ftp"}
	odd := strings.Contains(a.path, "/.") || strings.Contains(lower(a.path), "%2e") // it can lead to another folder
	for _, o := range k.all {
		if o.host != a.host {
			continue
		}
		if o.scheme == a.scheme || a.scheme == "https" {
			if a.path == o.path || !odd && strings.HasPrefix(a.path, o.path+"/") {
				return Verdict{}
			}
		}
		v.Beside = v.Beside || o.path != "" && o.path != a.path
	}
	return v
}

// ComposerLogins are the hosts in an auth.json for which the person has a login
// of their own. One for GitHub, GitLab or Bitbucket says nothing about the many
// projects there.
func ComposerLogins(data []byte) (hosts []string) {
	root, err := readJSON(data)
	if err != nil {
		return nil
	}
	for _, group := range []string{"http-basic", "bearer"} {
		if n := root.get(group); n != nil {
			hosts = append(hosts, n.keys...)
		}
	}
	return hosts
}
