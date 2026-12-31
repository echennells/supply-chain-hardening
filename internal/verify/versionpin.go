package verify

import (
	"fmt"
	filepath "path"
	"regexp"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
)

// upward calls f for the working directory and each folder above it, until f
// says that it is done.
func (c *runCtx) upward(f func(dir string) (done bool)) {
	if c.projects == nil || !strings.HasPrefix(c.projects.SearchFrom, "/") {
		return
	}
	dir := filepath.Clean(c.projects.SearchFrom)
	for range 64 {
		if f(dir) || dir == "/" {
			return
		}
		dir = filepath.Dir(dir)
	}
}

// nearest is the first file with one of these names from the working directory
// up, "" for none; the names go in the order that the tool looks.
func (c *runCtx) nearest(names ...string) (file string, data []byte, err error) {
	c.upward(func(dir string) bool {
		for _, n := range names {
			p := filepath.Join(dir, n)
			if data, err = probe.Content(c.opts.Resolver, p, maxProjectFile); data != nil || err != nil {
				file = p
				return true
			}
		}
		return false
	})
	return file, data, err
}

var (
	yarnPathRe = regexp.MustCompile(`(?m)^["']?yarnPath["']?[ \t]*:[ \t]*(.*?)[ \t\r]*$`)
	yarnFileRe = regexp.MustCompile(`(?:^|/)yarn-([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*)\.[cm]?js$`)
)

// yarnPathAsked is the Yarn that the yarnPath of a project starts, whichever
// one the shell starts (MEASURED, 4.19.0): its version if the name of the
// file says it, else the path.
func (c *runCtx) yarnPathAsked() (text, file string, err error) {
	if yarnIgnorePath(c.env) {
		return "", "", nil
	}
	c.upward(func(dir string) bool {
		if dir == filepath.Clean(c.opts.Home) || goosWindows && c.projects.AtHome(dir) {
			return false // the person's own file: verify asked that Yarn
		}
		p := filepath.Join(dir, ".yarnrc.yml")
		var data []byte
		if data, err = probe.Content(c.opts.Resolver, p, maxProjectFile); err != nil {
			file = p
			return true
		}
		m := yarnPathRe.FindSubmatch(data)
		if m == nil {
			return false
		}
		text, file = strings.Trim(string(m[1]), `"'`), p
		if v := yarnFileRe.FindStringSubmatch(text); v != nil {
			text = v[1]
		}
		return true
	})
	return text, file, err
}

var bundledWithRe = regexp.MustCompile(`(?m)^BUNDLED WITH[ \t\r]*\n[ \t]+([0-9][^\s]*)[ \t\r]*$`)

// checkBundlerPin: Bundler and RubyGems hand over to the Bundler that wrote
// the lock file of a project, and install it if it is not there (MEASURED:
// 4.1.2 to 2.6.9).
func (c *runCtx) checkBundlerPin(row string, host policy.Version, ownConfig string) {
	if parseYAMLKeyVal(ownConfig, "BUNDLE_VERSION") == "system" || c.env["BUNDLE_VERSION"] == "system" {
		return
	}
	gemfile, _, _ := c.nearest("gems.rb", "Gemfile")
	if gemfile == "" {
		return
	}
	lock := gemfile + ".lock"
	if filepath.Base(gemfile) == "gems.rb" {
		lock = filepath.Join(filepath.Dir(gemfile), "gems.locked")
	}
	data, err := probe.Content(c.opts.Resolver, lock, maxProjectFile)
	if err != nil {
		c.limitGate(row, StatusWEAK, fmt.Sprintf("sch could not read %s, which can ask for an older Bundler", sanitizeText(lock)))
		return
	}
	m := bundledWithRe.FindSubmatch(data)
	if m == nil {
		return
	}
	if v, text, ok := probe.ExtractSemver(string(m[1])); ok && v.Less(bundlerWait) {
		c.limitGate(row, StatusWEAK, fmt.Sprintf("this project asks for Bundler %s (%s), and Bundler %s hands over to it. That one has no waiting period", text, sanitizeText(lock), host))
	}
}

var (
	rustChannelRe = regexp.MustCompile(`^([0-9]+)\.([0-9]+)(?:\.([0-9]+))?(?:-.*)?$`)
	// rustMayPinRe finds a toolchain in a file that sch cannot read whole.
	rustMayPinRe = regexp.MustCompile(`channel|path|\\`)
	rustDatedRe  = regexp.MustCompile(`^(?:stable|beta|nightly)-([0-9]{4}-[0-9]{2}-[0-9]{2})(?:-.*)?$`)
)

// checkRustPin: rustup starts the toolchain that a project asks for.
func (c *runCtx) checkRustPin(row string) {
	file, data, err := c.nearest("rust-toolchain", "rust-toolchain.toml")
	if err != nil {
		c.limitGate(row, StatusWEAK, fmt.Sprintf("sch could not read %s, which can ask for an older Rust", sanitizeText(file)))
		return
	}
	if file == "" {
		return
	}
	// The old file without .toml may hold the name alone.
	body := strings.TrimPrefix(string(data), "\ufeff")
	channel := strings.TrimSpace(body)
	if strings.ContainsAny(channel, "\n[=") {
		t := readTableSettings(body, true, "toolchain")
		if t == nil && rustMayPinRe.MatchString(body) || strings.ContainsRune(t["toolchain.channel"], '\\') {
			c.limitGate(row, StatusWEAK, fmt.Sprintf("sch cannot tell which Rust %s asks for. An older one has no waiting period", sanitizeText(file)))
			return
		}
		channel = t.text("toolchain.channel")
		if channel == "" && t["toolchain.path"] == "" {
			return
		}
	}
	why := fmt.Sprintf("this project asks for Rust %s (%s), and rustup starts its cargo.", sanitizeText(channel), sanitizeText(file))
	if m := rustChannelRe.FindStringSubmatch(channel); m != nil {
		patch := m[3]
		if patch == "" {
			patch = "0"
		}
		if v, err := policy.ParseVersion(m[1] + "." + m[2] + "." + patch); err == nil && v.Less(cargoWait) {
			c.limitGate(row, StatusWEAK, why+" That one has no waiting period")
		}
		return
	}
	if m := rustDatedRe.FindStringSubmatch(channel); m != nil {
		if m[1] < "2026-11-12" { // the day of 1.100.0
			c.limitGate(row, StatusWEAK, why+" One from before 12 November 2026 may have no waiting period")
		}
		return
	}
	if channel == "" {
		c.limitGate(row, StatusWEAK, fmt.Sprintf("%s names a cargo of its own, which rustup starts. sch does not know its version", sanitizeText(file)))
	}
}
