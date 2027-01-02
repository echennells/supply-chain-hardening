//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// Extended rules report review items only. They identify execution surfaces,
// not intent. No project's parser, interpreter or package manager is invoked.
func binaryCandidate(name string) bool {
	switch matchBase(path.Dir(name)) {
	case ".vscode", ".cursor", ".claude", ".devcontainer", ".cargo", ".husky", "scripts", "hooks", "bin":
	default:
		return false
	}
	switch path.Ext(matchBase(name)) {
	case ".dll", ".exe", ".dylib", ".so", ".node":
		return true
	}
	return false
}

func extraCandidate(name string) bool {
	b, parent := matchBase(name), matchBase(path.Dir(name))
	switch b {
	case "makefile", "gnumakefile", "dockerfile", "setup.py", "sitecustomize.py", "usercustomize.py", "conftest.py",
		"gemfile", "rakefile", "extconf.rb", "composer.json", "build.rs", "generate.go", "main.go", ".envrc",
		".gitmodules", ".mcp.json", ".devcontainer.json", "pnpmfile.cjs", ".pnpmfile.cjs",
		"pnpmfile.mjs", ".pnpmfile.mjs", ".corepack.env", ".tool-versions", ".npm-extension.cjs":
		return true
	case "pre-commit", "pre-push", "post-checkout", "post-merge", "post-commit", "commit-msg", "prepare-commit-msg", "post-rewrite", "pre-rebase", "post-applypatch":
		return true
	case "mcp.json":
		return parent == ".cursor" || parent == ".vscode"
	case "settings.json", "settings.local.json":
		return parent == ".claude"
	case "devcontainer.json":
		return strings.Contains("/"+fold(name), "/.devcontainer/")
	}
	return binaryCandidate(name) || strings.HasSuffix(b, ".gemspec") || settingsKind(name) != ""
}

func (s *scanner) binary(name string, data []byte) {
	// Limit the noisy binary signal to tool and workspace directories.
	if len(data) < 4 {
		return
	}
	if string(data[:2]) == "MZ" || string(data[:4]) == "\x7fELF" || string(data[:4]) == "\xcf\xfa\xed\xfe" || string(data[:4]) == "\xfe\xed\xfa\xcf" || universalMach(data) {
		s.add(Review, "native-helper", name, 0, "A native binary is present in a tool or automation directory. Verify its provenance.")
	}
}

func universalMach(data []byte) bool {
	// A Java class shares the fat magic. Check a plausible architecture count.
	if len(data) < 8 {
		return false
	}
	switch string(data[:4]) {
	case "\xca\xfe\xba\xbe", "\xca\xfe\xba\xbf":
		return data[4] == 0 && data[5] == 0 && data[6] == 0 && data[7] > 0 && data[7] <= 32
	case "\xbe\xba\xfe\xca", "\xbf\xba\xfe\xca":
		return data[4] > 0 && data[4] <= 32 && data[5] == 0 && data[6] == 0 && data[7] == 0
	case "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xce":
		return true
	}
	return false
}

// toShell is a pipe, but not the second bar of ||, into a program that runs what it reads.
const toShell = `[^|\r\n]\|&?[ \t]*(?:tee\b[^|\r\n]*\|&?[ \t]*)?[({"' \t]*` + setsValue +
	`(?:sudo[ \t]+(?:-[ug][ \t]+\S+[ \t]+|-\S+[ \t]+)*)?(?:(?:/usr/bin/)?env[ \t]+(?:-\S+[ \t]+)*)?` + setsValue +
	`["']?(?:/(?:usr/(?:local/)?)?bin/)?(?:(?:sh|bash|zsh|dash|cmd|powershell|pwsh)\b|` +
	// These run what they read if no program is named, or if the given one says so.
	`(?:python3?(?:\.[0-9]+)?(?:\.exe)?(?:[ \t]+(?-i:-(?:-[\w=.:,/-]*|[ABEIOPRSTWbdiqsuvx0-9]*)))*` +
	`|(?:node(?:js)?|perl|ruby|php[0-9.]*|bun|deno)(?:\.exe)?(?:[ \t]+(?:run\b|(?-i:-(?:-[\w=.:,/-]*|[ABISTUWXbdinqsuvwx0-9]*))))*)` +
	`(?:["'\x60\\]|[ \t]*(?:$|[;&|)#\r\n]|[0-9]?>|/dev/stdin\b|/dev/fd/0\b)|[ \t]+-[ce][ \t]*(?:\$?'[^'\r\n]*|"(?:[^"\\\r\n]|\\.)*|\\"[^"\\\r\n]*)\b(?:exec|eval)\b)` +
	// A single - says so too, whatever options stand before it. -c, -e, -m, -n and -p name the code.
	`|(?:python3?(?:\.[0-9]+)?|node(?:js)?|perl|ruby|php[0-9.]*|bun|deno)(?:\.exe)?(?:[ \t]+(?:run\b|(?-i:-(?:-|[A-Zabdf-loq-z])[\w=.:,/-]*)))*[ \t]+--?(?:[ \t\r\n"'\x60)\\;&|]|$))`

// setsValue is any number of NAME=value before a command.
const setsValue = `(?:\w+=(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'|])*[ \t]+)*`

var (
	pipeInterpreter = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\r\n]*` + toShell +
		`|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^|\r\n]+\|[ \t]*(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[^\r\n]*\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString)\b` +
		`|(?:\b(?:sh|bash|zsh|eval|source)\b|(?:^|\s)\.)[ \t][^\r\n]*(?:\$\(|<\(|\x60)[ \t]*(?:curl|wget)\b`)
	networkRead     = regexp.MustCompile(`(?i)\b(?:fetch\s*\(|requests\.(?:get|post)\s*\(|urlopen\s*\(|curl\b|wget\b|open-uri\b|net/http\b|reqwest::)`)
	processLaunch   = regexp.MustCompile(`(?i)\b(?:child_process|eval\s*\(|exec\s*\(|subprocess\.|os\.system\s*\(|system\s*\(|command::new\s*\(|exec\.command\s*\(|shell_exec\s*\(|io\.popen\s*\()`)
	runnerSetting   = regexp.MustCompile(`(?i)^(?:(?:build|target\..+)\.)?(?:script-shell|yarn-path|yarnPath|rustc-wrapper|rustc-workspace-wrapper|runner|linker)\s*[:=]\s*[^#\s]`)
	authDisabled    = regexp.MustCompile(`(?i)^(?:strict-ssl|enableStrictSsl)\s*[:=]\s*["']?(?:0|false)["']?\s*(?:[#;]|$)`)
	insecureSource  = regexp.MustCompile(`(?i)^(?:\[[^\]]*\]\s*)?(?:(?:@[^: ]+:)?registry|npmRegistryServer|url|index)\s*[:=]\s*["']?(?:http://|git://|file:|ext::)`)
	remoteGenerator = regexp.MustCompile(`^//go:generate\s+.*(?:https?://|\bgo\s+run\s+[^\s]+@[^\s]+)`)
)

func (s *scanner) extraRules(name string, data []byte) {
	b := matchBase(name)
	if kind := settingsKind(name); kind != "" {
		s.settings(name, kind, data)
		return
	}
	switch b {
	case "devcontainer.json", ".devcontainer.json", "settings.json", "settings.local.json", "mcp.json", ".mcp.json":
		if extraCandidate(name) {
			s.workspace(name, data)
		}
		return
	case ".gitmodules":
		s.configLines(name, data, func(rule string, line int) { s.add(Review, rule, name, line, settingDetails[rule]) })
		return
	case ".tool-versions":
		s.toolVersions(name, data)
		return
	case ".corepack.env":
		if corepackSetting.Match(data) {
			s.add(Review, "tool-override", name, 0, settingDetails["tool-override"])
		}
		return
	case ".npm-extension.cjs":
		if len(bytes.TrimSpace(data)) > 0 {
			s.add(Review, "project-plugin", name, 0, "npm 12 runs this file during installation, also with install scripts disabled. Review it first.")
		}
	case ".pnpmfile.cjs", ".pnpmfile.mjs":
		if len(bytes.TrimSpace(data)) > 0 {
			s.add(Review, "project-plugin", name, 0, "pnpm runs this file during installation, also with install scripts disabled. Review it first.")
		}
	case "composer.json":
		doc, ok := readManifest(data)
		if !ok {
			s.unread(name, "Cannot inspect Composer scripts.")
			return
		}
		s.scriptPipelines(name, doc)
		open := false
		jsonValues(data, func(keys []string, value json.Token) {
			if len(keys) == 2 && keys[0] == "config" {
				open = open || keys[1] == "secure-http" && value == false || keys[1] == "disable-tls" && value == true
			}
		})
		if open {
			s.add(Review, "tls-disabled", name, 0, "The project lets Composer fetch packages without encryption. Review the sources.")
		}
		return
	case "sitecustomize.py", "usercustomize.py":
		if len(bytes.TrimSpace(data)) > 0 {
			s.add(Review, "python-startup", name, 0, "Python can import this module during startup if its directory is on the import path. Review it before using that environment.")
		}
	case "main.go", "generate.go":
		for i, raw := range bytes.Split(data, []byte{'\n'}) {
			if remoteGenerator.Match(bytes.TrimSpace(raw)) {
				s.add(Review, "external-generator", name, i+1, "A Go generation directive references an external source. Inspect it before running generation.")
				break
			}
		}
		return
	case "go.mod", "pyproject.toml", ".gitignore", "tasks.json":
		return
	}
	if requirements(b) || workspaceFile(name) {
		return
	}
	comment, start := commentMark(name), 0
	for raw := range bytes.Lines(continued(data, comment, lineEnd(name))) {
		at := start
		start += len(raw)
		line := bytes.TrimSpace(raw)
		if bytes.HasPrefix(line, []byte(comment)) {
			continue
		}
		if found := pipeInterpreter.FindIndex(raw); found != nil {
			// The match can begin lines earlier, at curl in a list of packages.
			shell := bytes.TrimRight(raw[:found[1]], " \t\r\n;&|)#>")
			s.pipe(name, lineOf(data, at+len(shell)-1))
			return
		}
	}
	// Co-occurrence is intentionally lower confidence. It does not establish
	// data flow.
	if near := nearbyCalls(data, comment); near > 0 {
		s.add(Review, "network-and-process", name, near, "A selected build or startup file contains nearby network and process indicators. Review their relationship.")
	}
}

var unsafeAddress = regexp.MustCompile(`(?i)^(?:(?:git\+)?http://|git://|https://[^#?]+\.(?:tgz|tar\.gz|tar|zip)(?:[#?].*)?$)`)

// npm takes an address at one of these as a Git repository and any other as a file.
var gitHost = regexp.MustCompile(`(?i)^https://(?:[^/@]*@)?(?:www\.)?(?:github\.com|gist\.github\.com|gitlab\.com|bitbucket\.org)/`)

// addresses looks at packages that do not come from a registry.
func (s *scanner) addresses(name string, data []byte) {
	from, manager := false, false
	visit := func(keys []string, value json.Token) {
		text, ok := value.(string)
		if !ok {
			return
		}
		if keys[0] == "pnpm" {
			keys = keys[1:]
		}
		switch {
		case len(keys) == 1:
			manager = manager || keys[0] == "packageManager" && strings.Contains(text, "://")
		case len(keys) > 1:
			switch keys[0] {
			case "dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions":
				lower := strings.ToLower(text)
				from = from || unsafeAddress.MatchString(text) || strings.HasPrefix(lower, "https://") && !gitHost.MatchString(text) && !strings.Contains(lower, ".git#") && !strings.HasSuffix(lower, ".git")
			}
		}
	}
	if !jsonValues(data, visit) {
		jsonValues(jsonc(data), visit) // Bun accepts comments
	}
	if from {
		s.add(Review, "source-transport", name, 0, "A package comes from a web address or an unencrypted Git address instead of a registry. No release age applies to it. Verify the origin.")
	}
	if manager {
		s.add(Review, "tool-override", name, 0, "The project names a web address as its package manager. Inspect it before you use Corepack.")
	}
}

func (s *scanner) pipe(name string, line int) {
	s.add(Review, "download-pipeline", name, line, "A download appears to feed an interpreter. Check the source and content verification.")
}

func (s *scanner) configLines(name string, data []byte, report func(rule string, line int)) {
	base := matchBase(name)
	n := 0
	section := ""
	for raw := range bytes.Lines(data) {
		n++
		line := bytes.TrimSpace(raw)
		if base == "bunfig.toml" && bytes.HasPrefix(line, []byte("[")) {
			section = string(line)
			continue
		}
		switch base {
		case ".npmrc", "bunfig.toml":
			projectSetting(base, section, string(line), n, report)
		case ".yarnrc.yml", "pnpm-workspace.yaml":
			if len(raw) == len(bytes.TrimLeft(raw, " \t")) {
				projectSetting(base, section, string(line), n, report)
			}
		}
		switch {
		case runnerSetting.Match(line):
			report("tool-override", n)
		case authDisabled.Match(line):
			report("tls-disabled", n)
		case insecureSource.Match(line):
			report("source-transport", n)
		}
	}
}

func (s *scanner) workspace(name string, data []byte) {
	obj, valid := object(jsonc(data))
	if !valid {
		s.unread(name, "Cannot parse selected workspace settings.")
		return
	}
	switch matchBase(name) {
	case "devcontainer.json", ".devcontainer.json":
		if raw, ok := obj["initializeCommand"]; ok && populated(raw) {
			s.add(Review, "container-host-init", name, 0, "A development container requests initialization on the host. Review the command outside the workspace.")
		}
	case "settings.json", "settings.local.json":
		var helper bool
		for _, k := range []string{"apiKeyHelper", "otelHeadersHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh"} {
			helper = helper || populated(obj[k])
		}
		status, ok := obj.child("statusLine")
		files, fok := obj.child("fileSuggestion")
		env, eok := obj.child("env")
		if !ok || !eok || !fok {
			s.unread(name, "Cannot parse agent command settings.")
		}
		if helper || populated(status["command"]) || populated(files["command"]) {
			s.add(Review, "agent-command", name, 0, "Project settings select an agent helper command. Review its purpose before trusting this workspace.")
		}
		if populated(env["PATH"]) || populated(env["NODE_OPTIONS"]) || populated(env["LD_PRELOAD"]) || populated(env["DYLD_INSERT_LIBRARIES"]) {
			s.add(Review, "tool-override", name, 0, "An agent setting changes executable lookup or loading. Review it before use.")
		}
		if raw, ok := obj["hooks"]; ok && populated(raw) {
			s.add(Review, "agent-hooks", name, 0, "Project settings specify agent hooks. Inspect the triggers and actions before granting trust.")
		}
	default:
		for _, key := range []string{"servers", "mcpServers"} {
			raw, ok := obj[key]
			if !ok {
				continue
			}
			servers, ok := object(raw)
			if !ok {
				s.unread(name, "Cannot parse local tool server definitions.")
				continue
			}
			hasCommand := false
			for _, entry := range servers {
				item, ok := object(entry)
				var command string
				if !ok || !item.get("command", &command) {
					s.unread(name, "Cannot parse local tool server definition.")
					continue
				}
				hasCommand = hasCommand || strings.TrimSpace(command) != "" || populated(item["headersHelper"])
			}
			if hasCommand {
				s.add(Review, "workspace-server", name, 0, "The project defines a local tool server command. Review the executable and arguments before enabling it.")
			}
		}
	}
}

func populated(raw []byte) bool {
	if absent(raw) {
		return false
	}
	// Other readers accept numbers that do not fit a float64.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if dec.Decode(&value) != nil {
		return true
	}
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	}
	return false
}

// commentMark is what starts a comment in this file. A shell takes a line that
// starts with // as a command.
func commentMark(name string) string {
	switch path.Ext(matchBase(name)) {
	case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".go", ".rs":
		return "//"
	}
	return "#"
}

// lineEnd is the character with which a command goes on in the next line.
func lineEnd(name string) byte {
	switch path.Ext(matchBase(name)) {
	case ".bat", ".cmd":
		return '^'
	case ".ps1":
		return '`'
	}
	return '\\'
}

func nearbyCalls(data []byte, comment string) int {
	if !networkRead.Match(data) || !processLaunch.Match(data) {
		return 0
	}
	line, net, launch := 0, -10, -10
	for raw := range bytes.Lines(data) {
		line++
		trim := bytes.TrimSpace(raw)
		if comment != "" && bytes.HasPrefix(trim, []byte(comment)) {
			continue
		}
		if networkRead.Match(trim) {
			net = line
		}
		if processLaunch.Match(trim) {
			launch = line
		}
		if line-net <= 4 && line-launch <= 4 {
			return line
		}
	}
	return 0
}

func (s *scanner) scriptPipelines(name string, doc manifest) {
	for _, entry := range doc.Scripts {
		// Composer runs the entries of a list one by one.
		var lines []string
		if json.Unmarshal(entry, &lines) != nil {
			lines = nil
		}
		for _, line := range append(lines, scriptCommand(entry)) {
			if pipeInterpreter.MatchString(line) || decodesInline(line) {
				s.pipe(name, 0)
				return
			}
		}
	}
}

// Review literal declarations only. No manager or configuration expansion runs.
// Do not copy arbitrary project-controlled keys, values or comments into output.
func projectSetting(base, section, line string, n int, report func(rule string, line int)) {
	sep := "="
	if base == ".yarnrc.yml" || base == "pnpm-workspace.yaml" {
		sep = ":"
	}
	key, v, ok := strings.Cut(line, sep)
	if !ok {
		return
	}
	key = strings.Trim(strings.TrimSpace(key), "\"'")
	v, _, _ = strings.Cut(v, "#")
	if base == ".npmrc" {
		v, _, _ = strings.Cut(v, ";")
	}
	v = strings.ToLower(strings.Trim(strings.TrimSpace(v), "\"'"))
	disabled := v == "0" || v == "false"
	enabled := v == "1" || v == "true"
	var override bool
	switch base {
	case ".npmrc":
		switch strings.ToLower(key) {
		case "ignore-scripts":
			override = disabled
		case "min-release-age", "minimum-release-age":
			override = v == "0"
		}
	case ".yarnrc.yml":
		override = key == "enableScripts" && enabled || key == "npmMinimalAgeGate" && v == "0"
		if key == "plugins" && v != "[]" && v != "null" && v != "false" {
			report("project-plugin", n)
		}
	case "pnpm-workspace.yaml":
		override = key == "minimumReleaseAge" && v == "0" || key == "ignoreScripts" && disabled || key == "dangerouslyAllowAllBuilds" && enabled
	case "bunfig.toml":
		override = (section == "[install]" && key == "minimumReleaseAge" || section == "" && key == "install.minimumReleaseAge") && v == "0"
	}
	if override {
		report("policy-override", n)
	}
}
