// Package selfcheck tells a per-user config file that is exactly what v2 or v3
// wrote from anything else, as v2's files/user-config.sh does (user_cfg_class),
// and signs a new one the way v2 signs it (ucf_sign), so v3 and v2 recognise each
// other's files.
//
// The scheme: the marker line ("# Managed by ...", "; Managed by ..." or
// "<!-- Managed by ... -->"), on line 1 or 2, carries "; self-check
// sha256:<hex>", the checksum of the rest of the file. A file with a matching
// checksum is ours; one with any other is not. A file from before the checksum is
// ours only when every line in it is one some version of v2 wrote (the patterns
// in patterns.go and the line checksums in lines.go). Composer's JSON has no
// comment to carry a marker, so it is judged by its lines alone. dotnet's own
// first-run NuGet.Config is "stock": replaceable, but not ours.
//
// Pure: content comes in as bytes. Nothing here returns or formats file content.
package selfcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
)

// Kind is a per-user file, by the name files/user-config.sh gives it.
type Kind string

// The kinds v2 replaces whole (UCF_KINDS in files/user-config.sh, and
// npm-global, npm's global config). ~/.npmrc is merged instead: package npmrc.
const (
	PnpmYAML     Kind = "pnpm-yaml"
	PnpmRC       Kind = "pnpm-rc"
	Yarn         Kind = "yarn"
	Pip          Kind = "pip"
	UV           Kind = "uv"
	Bun          Kind = "bun"
	Bundler      Kind = "bundler"
	Cargo        Kind = "cargo"
	Maven        Kind = "maven"
	NuGet        Kind = "nuget"
	Composer     Kind = "composer"
	ComposerHome Kind = "composer-home"
	NpmGlobal    Kind = "npm-global"
)

// Kinds lists every kind.
var Kinds = []Kind{PnpmYAML, PnpmRC, Yarn, Pip, UV, Bun, Bundler, Cargo, Maven, NuGet, Composer, ComposerHome, NpmGlobal}

func known(k Kind) bool {
	for _, x := range Kinds {
		if x == k {
			return true
		}
	}
	return false
}

func isComposer(k Kind) bool { return k == Composer || k == ComposerHome }

// Class is what a file is to v2 and v3.
type Class int

const (
	// Foreign is anything that is not exactly what this project wrote: the user's.
	Foreign Class = iota
	// Ours is exactly what v2 or v3 wrote (or empty, or whitespace only).
	Ours
	// Stock is dotnet's own first-run NuGet.Config: nuget.org and nothing else.
	Stock
)

func (c Class) String() string {
	switch c {
	case Ours:
		return "ours"
	case Stock:
		return "stock"
	}
	return "foreign"
}

var errNUL = errors.New("holds a NUL byte")

// Written is the file v2 writes for a kind's body (ucf_replace): the body with
// its marker signed and one final newline; Composer's unsigned, likewise ended
// with one newline. (v2's role passes Composer's body with a leading "x" so
// Ansible keeps it a string, and user-config.sh cuts it: that is transport, not
// content, and the body here has none.)
func Written(k Kind, body []byte) ([]byte, error) {
	if !known(k) {
		return nil, errors.New("unknown kind")
	}
	if bytes.IndexByte(body, 0) >= 0 {
		return nil, errNUL
	}
	if isComposer(k) {
		return append(bytes.TrimRight(bytes.Clone(body), "\n"), '\n'), nil
	}
	return Sign(body)
}

var errNoMarker = errors.New("no marker line on line 1 or 2")

// Sign is ucf_sign, then ucf_replace's trailing newline: the body's trailing
// newlines cut, the marker line (the first of lines 1 and 2 that opens with
// "# Managed by " or "; Managed by ", or is "<!-- Managed by ... -->") given
// "; self-check sha256:<hex>" (before " -->" in XML), and one newline added.
// The sum covers the rest of the body as bodyForSum gives it.
func Sign(body []byte) ([]byte, error) {
	if bytes.IndexByte(body, 0) >= 0 {
		return nil, errNUL
	}
	lines := bytes.Split(bytes.TrimRight(body, "\n"), []byte("\n"))
	at := -1
	for i := 0; i < 2 && i < len(lines); i++ {
		if looseMarker(lines[i]) {
			at = i
			break
		}
	}
	if at < 0 {
		return nil, errNoMarker
	}
	sum := Sum("sha256", bodyForSum(lines, at, true))
	m := lines[at]
	var signed []byte
	if bytes.HasSuffix(m, []byte(" -->")) {
		signed = append(append(bytes.Clone(m[:len(m)-4]), "; self-check "+sum...), " -->"...)
	} else {
		signed = append(bytes.Clone(m), "; self-check "+sum...)
	}
	var out bytes.Buffer
	for i, l := range lines {
		if i == at {
			l = signed
		}
		out.Write(l)
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

// looseMarker is ucf_sign's test for the line to sign (a case pattern).
func looseMarker(l []byte) bool {
	if bytes.HasPrefix(l, []byte("# Managed by ")) || bytes.HasPrefix(l, []byte("; Managed by ")) {
		return true
	}
	const x = "<!-- Managed by "
	return bytes.HasPrefix(l, []byte(x)) && bytes.HasSuffix(l[len(x):], []byte(" -->"))
}

var (
	// ucf_body's two sed substitutions: the cutoff lines the age-gate refresh
	// advances in place count without their date (files/user-config.sh:264-267,
	// the shape templates/age-gate-refresh.sh.j2 rewrites).
	excludeNewerRe = regexp.MustCompile(`^exclude-newer = "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]*Z"$`)
	priorToRe      = regexp.MustCompile(`^uploaded-prior-to = [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]*Z$`)
)

// bodyForSum is ucf_body (files/user-config.sh:261-268): the lines but the
// marker (index at), each ended with a newline, the cutoff lines without their
// date. eol is whether the file ended with a newline: sed leaves a last line
// that had none without one, so a file that lost its last newline sums
// differently.
func bodyForSum(lines [][]byte, at int, eol bool) []byte {
	var b bytes.Buffer
	for i, l := range lines {
		if i == at {
			continue
		}
		switch {
		case excludeNewerRe.Match(l):
			b.WriteString(`exclude-newer = ""`)
		case priorToRe.Match(l):
			b.WriteString("uploaded-prior-to = ")
		default:
			b.Write(l)
		}
		if i < len(lines)-1 || eol {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// Sum is ucf_sum: "sha256:<hex>", or with algo "cksum" POSIX cksum's
// "cksum:<crc>-<length>". Any other algorithm is computed as sha256, as v2 does,
// so it never matches a marker that names it.
func Sum(algo string, data []byte) string {
	if algo == "cksum" {
		return "cksum:" + strconv.FormatUint(uint64(Cksum(data)), 10) + "-" + strconv.Itoa(len(data))
	}
	h := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(h[:])
}

// The strict marker of ucf_marker and user_cfg_class, on line 1 or 2.
var markerRe = regexp.MustCompile(`^(# |; |<!-- )Managed by (ansible-supply-chain-security|supply-chain-harden|supply-chain-harden action)(; self-check ([a-z0-9]+:[0-9a-f-]+))?( -->)?$`)

// Marker is ucf_marker: the 1-based number of the marker line (0 for none) and
// the checksum it carries ("" for none).
func Marker(content []byte) (line int, sum string) {
	ls := fileLines(content)
	for i := 0; i < 2 && i < len(ls); i++ {
		if m := markerRe.FindSubmatch(ls[i]); m != nil {
			return i + 1, string(m[4])
		}
	}
	return 0, ""
}

// fileLines splits as `read` and sed see a file: on newlines, a last line
// without one still a line, and no empty line after a final newline.
func fileLines(content []byte) [][]byte {
	if len(content) == 0 {
		return nil
	}
	ls := bytes.Split(content, []byte("\n"))
	if len(ls[len(ls)-1]) == 0 {
		ls = ls[:len(ls)-1]
	}
	return ls
}

// Classify is user_cfg_class: ours, stock or foreign.
//
// Content holding a NUL byte is foreign. v2's bash and grep cannot judge it
// (read drops the byte, and grep calls the file binary and prints none of its
// lines, so a file whose only other lines are a token could pass as ours).
// DECISION FOR ERIC: this fixes a v2 defect (user_cfg_class calls 44 of the
// corpus's 52 NUL inputs ours, and v2 then replaces them with no copy).
func Classify(k Kind, content []byte) Class {
	if !known(k) || bytes.IndexByte(content, 0) >= 0 {
		return Foreign
	}
	if n, sum := Marker(content); sum != "" {
		algo, _, _ := bytes.Cut([]byte(sum), []byte(":"))
		lines := fileLines(content)
		eol := len(content) > 0 && content[len(content)-1] == '\n'
		if Sum(string(algo), bodyForSum(lines, n-1, eol)) == sum {
			return Ours
		}
		return Foreign
	}
	if oldFile(k, content) {
		return Ours
	}
	if k == NuGet && nugetStock(content) {
		return Stock
	}
	return Foreign
}

// posixSpace is [:space:] in the C locale, which tr -d '[:space:]' removes.
func posixSpace(c byte) bool { return c == ' ' || (c >= '\t' && c <= '\r') }

func stripSpace(b []byte) []byte {
	var o []byte
	for _, c := range b {
		if !posixSpace(c) {
			o = append(o, c)
		}
	}
	return o
}

var (
	oldMarkerRe     = `(# |; |<!-- )Managed by (ansible-supply-chain-security|supply-chain-harden|supply-chain-harden action)( -->)?`
	bundlerCooldown = regexp.MustCompile(`^(BUNDLE_COOLDOWN: )"[0-9]+"$`)
	// The two ~/.bundle/config files of the role from before the marker,
	// lines joined by spaces (ucf_old_file).
	bundlerOld = []string{
		`--- BUNDLE_FROZEN: "true" BUNDLE_DEPLOYMENT: "true" BUNDLE_DISABLE_EXEC_LOAD: "true" `,
		`--- BUNDLE_FROZEN: "true" BUNDLE_COOLDOWN: N BUNDLE_DISABLE_CHECKSUM_VALIDATION: "false" `,
	}
	// wholeLine[k] is the grep -vxE pattern of ucf_old_file: k's settings or
	// an unsigned marker. composerLine is Composer's settings alone.
	wholeLine    = map[Kind]*regexp.Regexp{}
	composerLine = regexp.MustCompile(`^(?:` + v2Settings[Composer] + `)$`)
)

func init() {
	for _, k := range Kinds {
		re := v2Settings[k]
		if isComposer(k) {
			re = v2Settings[Composer]
		}
		alt := oldMarkerRe
		if re != "" {
			alt = re + "|" + oldMarkerRe
		}
		wholeLine[k] = regexp.MustCompile(`^(?:` + alt + `)$`)
	}
}

// grepV is `grep -vxE <re>`: the lines no alternative matches whole.
func grepV(re *regexp.Regexp, content []byte) [][]byte {
	var out [][]byte
	for _, l := range fileLines(content) {
		if !re.Match(l) {
			out = append(out, l)
		}
	}
	return out
}

// oldFile is ucf_old_file: a file with no checksum that holds only lines this
// project has written.
func oldFile(k Kind, content []byte) bool {
	rest := stripSpace(content)
	if len(rest) == 0 {
		return true
	}
	switch {
	case isComposer(k):
		// what composer itself writes the first time it is asked anything
		if string(rest) == "{}" || string(rest) == `{"config":{}}` {
			return true
		}
		var left []byte
		for _, l := range grepV(composerLine, content) {
			left = append(left, l...)
		}
		return len(stripSpace(left)) == 0
	case k == Bundler:
		var j []byte
		for _, l := range fileLines(content) {
			j = append(j, bundlerCooldown.ReplaceAll(l, []byte("${1}N"))...)
			j = append(j, ' ')
		}
		if len(content) > 0 && content[len(content)-1] != '\n' {
			j = j[:len(j)-1] // tr '\n' ' ' leaves no space after a last line with no newline
		}
		for _, s := range bundlerOld {
			if string(j) == s {
				return true
			}
		}
	}
	if k != Cargo && k != Maven && k != NuGet {
		if n, _ := Marker(content); n == 0 {
			return false
		}
	}
	for _, l := range grepV(wholeLine[k], content) {
		if len(l) == 0 {
			continue
		}
		if k != Cargo && k != Maven && k != NuGet && l[0] != '#' && l[0] != ';' {
			return false
		}
		if !OurLine(l) {
			return false
		}
	}
	return true
}

// OurLine is ucf_our_line: the cksum CRC of the line, each run of digits
// replaced by N, with a newline, is in UCF_LINES.
func OurLine(l []byte) bool {
	var b []byte
	for i := 0; i < len(l); i++ {
		if l[i] >= '0' && l[i] <= '9' {
			for i+1 < len(l) && l[i+1] >= '0' && l[i+1] <= '9' {
				i++
			}
			b = append(b, 'N')
			continue
		}
		b = append(b, l[i])
	}
	b = append(b, '\n')
	c := Cksum(b)
	lo, hi := 0, len(v2LineSums)
	for lo < hi {
		m := (lo + hi) / 2
		switch {
		case v2LineSums[m] == c:
			return true
		case v2LineSums[m] < c:
			lo = m + 1
		default:
			hi = m
		}
	}
	return false
}

const nugetStockText = `<?xmlversion="1.0"encoding="utf-8"?><configuration><packageSources><addkey="nuget.org"value="https://api.nuget.org/v3/index.json"protocolVersion="3"/></packageSources></configuration>`

var xmlCommentRe = regexp.MustCompile(`<!--[^>]*-->`)

// nugetStock: dotnet's first-run NuGet.Config, compared as v2 compares it: line
// breaks dropped, a leading UTF-8 byte-order mark cut, comments with no ">" in
// them removed, then spaces and tabs dropped.
func nugetStock(content []byte) bool {
	b := bytes.ReplaceAll(bytes.ReplaceAll(content, []byte("\r"), nil), []byte("\n"), nil)
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	b = xmlCommentRe.ReplaceAll(b, nil)
	b = bytes.ReplaceAll(bytes.ReplaceAll(b, []byte(" "), nil), []byte("\t"), nil)
	return string(b) == nugetStockText
}

// v2HeaderAliases: for a file sch replaces by its header alone
// (plan.Step.ManagedMarker), the header v2's other writer put on the same file.
// $CARGO_HOME/cooldown.toml: v2's role puts the key on line 2
// (templates/cargo-cooldown.toml.j2), and action/harden.sh puts the value on
// line 1 (action/harden.sh:4937 at 9afc687; MEASURED with harden.sh
// --home-only), neither with a self-check.
var v2HeaderAliases = map[string][]string{
	"# Managed by ansible-supply-chain-security. Local edits are overwritten.": {"# Managed by supply-chain-harden"},
}

// ManagedHeaders are the header lines that mark a file as written by sch or
// v2 for a step whose own header is marker: marker, then any v2 header for
// the same file.
func ManagedHeaders(marker string) []string {
	return append([]string{marker}, v2HeaderAliases[marker]...)
}

var etcMarkerRe = regexp.MustCompile(`Managed by (ansible-supply-chain-security|supply-chain-harden)`)

// EtcMarkedV2 is v2's test for an /etc file it may overwrite
// (tasks/preflight.yml:257, `grep -qE "Managed by (ansible-supply-chain-security|
// supply-chain-harden)"`): the marker text anywhere in the file. It vouches for
// nothing else in the file: a registry or token added below the marker passes.
func EtcMarkedV2(content []byte) bool { return etcMarkerRe.Match(content) }

// crcTable is the CRC-32 of POSIX cksum: polynomial 0x04C11DB7, most
// significant bit first, not reflected.
var crcTable = func() (t [256]uint32) {
	for i := range t {
		c := uint32(i) << 24
		for range 8 {
			if c&0x80000000 != 0 {
				c = c<<1 ^ 0x04C11DB7
			} else {
				c <<= 1
			}
		}
		t[i] = c
	}
	return t
}()

// Cksum is the CRC POSIX cksum prints: the data, then its length in as few
// bytes as hold it, least significant first, then complemented.
func Cksum(data []byte) uint32 {
	var c uint32
	for _, b := range data {
		c = c<<8 ^ crcTable[byte(c>>24)^b]
	}
	for n := uint64(len(data)); n > 0; n >>= 8 {
		c = c<<8 ^ crcTable[byte(c>>24)^byte(n)]
	}
	return ^c
}

// ComposerAuditKept is what both halves of apply say about a config that
// DropsComposerAudit keeps as it is.
const ComposerAuditKept = "left as it is: it holds sch's audit settings, and sch does not know the Composer found now, if any, as one that has them; a new waiting time does not reach this file"

// DropsComposerAudit protects an existing managed config on a repeat
// apply when discovery loses the version evidence needed to render an
// audit setting. Match only the fixed keys in sch's own template.
// "block-abandoned" is not one: v2 and earlier builds wrote it and sch
// no longer does, so replacing such a file drops it on purpose.
// Never reuse bytes from the previous file to construct a replacement.
func DropsComposerAudit(kind Kind, old, next []byte) bool {
	if !isComposer(kind) {
		return false
	}
	for _, key := range []string{`"audit"`, `"block-insecure"`} {
		if bytes.Contains(old, []byte(key)) && !bytes.Contains(next, []byte(key)) {
			return true
		}
	}
	return false
}
