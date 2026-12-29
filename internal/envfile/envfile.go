// Package envfile writes this project's block into a file another program
// reads line by line, keeping every other line of the host's as it was.
//
// Environment is /etc/environment, as v2's tasks/shell_env.yml writes it with
// ansible.builtin.blockinfile: the block between two marker lines, replaced in
// place when both are there, added at the end when neither is. Zshenv is
// macOS's /etc/zshenv (decision 33): sch's own markers, and a new block goes
// first in the file (decision 37), so that no line of the host's runs before
// it (zsh runs the file line by line, and a line above the block could end
// the file, as return or exit do, leave a quote or a heredoc open, carry on
// with a trailing backslash, or change what export means, as an alias does).
// Only lines below it can change what it set: the host's own, which root
// writes, and the person's own startup files, which could change anything
// anyway.
//
// Both refuse what blockinfile would handle in a way a reader may not agree
// on, or that would leave two blocks: a control character or a line break
// other than \n, bytes that are not UTF-8, a marker that is half there,
// doubled, out of order or not exactly the marker (any line that names
// SUPPLY CHAIN HARDENING, the other format's markers included). A refusal of
// the host's file, rather than of the block, is a *FileError. Zshenv also
// refuses a block that is not only comments, blank lines and fill lines
// (FillLine), so nothing in it expands, globs or continues onto the next
// line, but for a cutoff in the one form of FillCutoff, and each of its
// variables is set only where the environment does not have it yet (decision
// 35). A refusal names no value from the file.
//
// Pure: bytes in, bytes out.
package envfile

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Marker is blockinfile's marker (tasks/shell_env.yml); {mark} is BEGIN or END.
const Marker = "# {mark} SUPPLY CHAIN HARDENING (managed by ansible)"

// ZshenvMarker is the marker of sch's block in /etc/zshenv.
const ZshenvMarker = "# {mark} SUPPLY CHAIN HARDENING (managed by sch)"

// a line that mentions the block but is not exactly a marker
var lookalike = []byte("SUPPLY CHAIN HARDENING")

// FileError is a refusal of the host's file, not of the block: what the file
// holds (a control character, bytes that are not UTF-8) or how its markers
// stand. On macOS a default apply skips the env layer for such a
// /etc/zshenv (decision 36).
type FileError struct{ msg string }

func (e *FileError) Error() string { return e.msg }

func fileError(err error) error {
	if err == nil {
		return nil
	}
	return &FileError{err.Error()}
}

// Format is one file's block: its markers, and where a new block goes.
type Format struct {
	begin, end string
	top        bool // a new block goes first in the file, not last
	fill       bool // the block may hold only comments, blank lines and fill lines (FillLine)
}

func format(marker string, top, fill bool) Format {
	return Format{
		begin: strings.Replace(marker, "{mark}", "BEGIN", 1) + "\n",
		end:   strings.Replace(marker, "{mark}", "END", 1) + "\n",
		top:   top,
		fill:  fill,
	}
}

var (
	// Environment is /etc/environment's block (v2's blockinfile).
	Environment = format(Marker, false, false)
	// Zshenv is /etc/zshenv's block (macOS, decisions 33, 35 and 37).
	Zshenv = format(ZshenvMarker, true, true)
)

// Top reports whether a new block goes first in the file. Apply then adds
// nothing to the host's bytes (no line break before the block), so Remove
// never has one to take away.
func (f Format) Top() bool { return f.top }

// Apply is Environment.Apply.
func Apply(existing []byte, exists bool, block []byte) ([]byte, error) {
	return Environment.Apply(existing, exists, block)
}

// Remove is Environment.Remove.
func Remove(existing []byte, trimAddedNL bool) ([]byte, bool, error) {
	return Environment.Remove(existing, trimAddedNL)
}

// Apply returns the file with block in it. existing is the file as it is;
// exists is false when there is none. block is the lines to put between the
// markers (for /etc/environment, sch_environment_pairs without the empty ones,
// joined by \n); a final newline is added when it has none.
func (f Format) Apply(existing []byte, exists bool, block []byte) ([]byte, error) {
	if err := f.checkBlock(block); err != nil {
		return nil, err
	}
	if !exists {
		existing = nil
	}
	if err := checkText(existing, "the file"); err != nil {
		return nil, fileError(err)
	}
	// blockinfile's lines: split after each \n (the only break left).
	lines := splitKeep(existing)
	n0, n1, err := f.markers(lines)
	if err != nil {
		return nil, fileError(err)
	}
	at := len(lines)
	if f.top {
		at = 0
	}
	if n0 >= 0 {
		lines = append(lines[:n0:n0], lines[n1+1:]...)
		at = n0
	}
	// a line break before the block
	if at > 0 && !strings.HasSuffix(lines[at-1], "\n") {
		lines[at-1] += "\n"
	}
	b := string(block)
	if !strings.HasSuffix(b, "\n") {
		b += "\n"
	}
	var out strings.Builder
	for _, l := range lines[:at] {
		out.WriteString(l)
	}
	out.WriteString(f.begin + b + f.end)
	for _, l := range lines[at:] {
		out.WriteString(l)
	}
	return []byte(out.String()), nil
}

// Remove strips this project's marked block from existing, leaving every other
// line byte-for-byte intact. When trimAddedNL is true and the block stood at
// the end of the file after a line to which Apply appended a trailing newline,
// that single newline is removed so the original file without trailing newline
// round-trips byte-for-byte. Returns removed=false if neither marker is present.
func (f Format) Remove(existing []byte, trimAddedNL bool) ([]byte, bool, error) {
	if err := checkText(existing, "the file"); err != nil {
		return nil, false, fileError(err)
	}
	lines := splitKeep(existing)
	n0, n1, err := f.markers(lines)
	if err != nil {
		return nil, false, fileError(err)
	}
	if n0 < 0 {
		return existing, false, nil
	}
	kept := make([]string, 0, len(lines)-(n1-n0+1))
	kept = append(kept, lines[:n0]...)
	kept = append(kept, lines[n1+1:]...)
	if trimAddedNL && n0 > 0 && len(kept) == n0 {
		kept[n0-1] = strings.TrimSuffix(kept[n0-1], "\n")
	}
	var out strings.Builder
	for _, l := range kept {
		out.WriteString(l)
	}
	return []byte(out.String()), true, nil
}

// Block returns the lines between the markers (nil, false when the file has
// no block), refusing what Remove refuses.
func (f Format) Block(existing []byte) ([]byte, bool, error) {
	if err := checkText(existing, "the file"); err != nil {
		return nil, false, fileError(err)
	}
	lines := splitKeep(existing)
	n0, n1, err := f.markers(lines)
	if err != nil || n0 < 0 {
		return nil, false, fileError(err)
	}
	return []byte(strings.Join(lines[n0+1:n1], "")), true, nil
}

// Intact reports whether existing still holds a block as this format writes
// it, whatever its other lines hold, which Block and Apply may refuse (ZSH2-4:
// a host's later CR or look-alike line leaves sch's block where it was, and
// zsh still runs it): exactly one line that is the begin marker and one that
// is the end marker, after it, and between them only lines the block may
// hold (for Zshenv, those ZshenvVars takes).
func (f Format) Intact(existing []byte) bool {
	lines := splitKeep(existing)
	n0, n1 := -1, -1
	for i, l := range lines {
		switch l {
		case f.begin:
			if n0 >= 0 {
				return false
			}
			n0 = i
		case f.end:
			if n1 >= 0 {
				return false
			}
			n1 = i
		}
	}
	if n0 < 0 || n1 < n0 {
		return false
	}
	block := []byte(strings.Join(lines[n0+1:n1], ""))
	if len(bytes.TrimSpace(block)) == 0 || checkText(block, "the block") != nil || bytes.Contains(block, lookalike) {
		return false
	}
	if f.fill {
		vars, err := ZshenvVars(block)
		return err == nil && len(vars) > 0
	}
	return true
}

// Above counts the lines above the block that are not blank or a comment:
// lines zsh runs before it (decision 37: a new block goes first, and a later
// apply leaves it where it is). 0 when there is no block, or for what Block
// refuses.
func (f Format) Above(existing []byte) int {
	if checkText(existing, "the file") != nil {
		return 0
	}
	lines := splitKeep(existing)
	n0, _, err := f.markers(lines)
	if err != nil || n0 <= 0 {
		return 0
	}
	return runLines(lines[:n0])
}

// AboveIntact is Above for a file Intact takes, whatever its other lines
// hold (ZFU1-2: a host line above the block that Block refuses, a CR in a
// `return 0`, is still run before it): the lines above the one begin marker
// that are not blank or a comment, a CR at a line's end taken as blank. 0
// when Intact does not take the file.
func (f Format) AboveIntact(existing []byte) int {
	if !f.Intact(existing) {
		return 0
	}
	lines := splitKeep(existing)
	return runLines(lines[:slices.Index(lines, f.begin)])
}

// runLines counts the lines that are not blank or a comment.
func runLines(lines []string) int {
	n := 0
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			n++
		}
	}
	return n
}

// markers finds the block's two marker lines: -1, -1 when neither is there.
func (f Format) markers(lines []string) (int, int, error) {
	n0, n1 := -1, -1
	for i, l := range lines {
		switch {
		case l == f.begin:
			if n0 >= 0 {
				return 0, 0, errors.New("the file has two begin markers")
			}
			n0 = i
		case l == f.end:
			if n1 >= 0 {
				return 0, 0, errors.New("the file has two end markers")
			}
			n1 = i
		case bytes.Contains([]byte(l), lookalike):
			return 0, 0, errors.New("a line of the file looks like a marker of the block but is not one")
		}
	}
	switch {
	case n0 < 0 && n1 < 0:
	case n0 < 0 || n1 < 0:
		return 0, 0, errors.New("the file has one marker of the block without the other")
	case n1 < n0:
		return 0, 0, errors.New("the file's end marker comes before its begin marker")
	}
	return n0, n1, nil
}

func splitKeep(b []byte) []string {
	var out []string
	s := string(b)
	for s != "" {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:i+1])
		s = s[i+1:]
	}
	return out
}

// checkText refuses bytes that are not UTF-8, any control character but tab
// and \n, DEL, and the Unicode line breaks Python's splitlines() honours
// (U+0085, U+2028, U+2029).
func checkText(b []byte, what string) error {
	if !utf8.Valid(b) {
		return errors.New(what + " is not UTF-8")
	}
	for _, r := range string(b) {
		if (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return errors.New(what + " holds a control character or a line break other than \\n")
		}
	}
	return nil
}

func (f Format) checkBlock(block []byte) error {
	if len(bytes.TrimSpace(block)) == 0 {
		return errors.New("the block is empty")
	}
	if err := checkText(block, "the block"); err != nil {
		return err
	}
	if bytes.Contains(block, lookalike) {
		return errors.New("the block holds a marker")
	}
	if f.fill {
		if _, err := ZshenvVars(block); err != nil {
			return err
		}
	}
	return nil
}

// Fill lines (decision 35). Each sets its variable, and exports it, only
// where the environment does not have it yet; a variable that is set, even
// to an empty value, is left alone:
//
//	[ -n "${NAME+x}" ] || export NAME='value'
//
// ${NAME+x} is x for a set NAME and empty for an unset one, and reading it
// is not an error under nounset. The value is in single quotes, inside which
// zsh expands nothing, and holds no single quote, so the line ends where it
// seems to. No command of the line fails but the test, and a list a test
// fails in does not stop zsh under errexit or errreturn. A cutoff has a value
// that zsh works out (FillCutoff), in one fixed form.
const (
	fillOpen = `[ -n "${`
	fillMid  = `+x}" ] || export `
)

// FillLine is the fill line for name and value. A name that is not a shell
// identifier, and a value holding a single quote, a control character or
// what checkText refuses, are refused (render then writes no block at all).
func FillLine(name, value string) (string, error) {
	if !isName(name) {
		return "", errors.New("not a variable name")
	}
	if !fillValue(value) {
		return "", errors.New("a value of the env layer cannot be written to /etc/zshenv")
	}
	line := fillOpen + name + fillMid + name + "='" + value + "'"
	if _, ok := parseFill(line); !ok {
		return "", errors.New("a value of the env layer cannot be written to /etc/zshenv")
	}
	return line, nil
}

// parseFill reads a fill line: its variable and its value.
func parseFill(line string) (Var, bool) {
	rest, ok := strings.CutPrefix(line, fillOpen)
	if !ok {
		return Var{}, false
	}
	name, rest, ok := strings.Cut(rest, fillMid)
	if !ok || !isName(name) {
		return Var{}, false
	}
	rest, ok = strings.CutPrefix(rest, name+"=")
	if !ok {
		return Var{}, false
	}
	if m := fillCutoffRe.FindStringSubmatch(rest); m != nil {
		h, err := strconv.Atoi(m[1])
		return Var{Name: name, Value: m[2], Hours: h}, err == nil
	}
	if len(rest) < 2 || rest[0] != '\'' || rest[len(rest)-1] != '\'' {
		return Var{}, false
	}
	val := rest[1 : len(rest)-1]
	if !fillValue(val) {
		return Var{}, false
	}
	return Var{Name: name, Value: val}, true
}

// fillValue reports whether value can stand between a fill line's single
// quotes: no single quote, and text checkText takes on one line. FillLine
// writes and parseFill reads exactly these, so no line is read that sch
// would not write.
func fillValue(value string) bool {
	return !strings.ContainsAny(value, "'\n") && checkText([]byte(value), "the value") == nil
}

// ZshenvLine reports whether line is one sch's /etc/zshenv block may hold: a
// blank line, a comment, or a fill line. A comment is a line that starts with
// # and holds no quote, backslash, $ or backquote, so it could not open a
// quote or carry on to the next line even where # did not start a comment.
func ZshenvLine(line string) bool {
	switch {
	case line == "":
		return true
	case strings.HasPrefix(line, "#"):
		return !strings.ContainsAny(line, "'\"`$\\")
	}
	_, ok := parseFill(line)
	return ok
}

// Var is a variable of the block and the value it fills in. For a cutoff that
// the shell counts at login, Hours says how far back, and Value is the date
// that it gets if that fails.
type Var struct {
	Name, Value string
	Hours       int
}

// ZshenvVars reads the variables of a /etc/zshenv block (the lines between
// its markers, as Block returns them), in order. Any line that is not one
// ZshenvLine takes, a variable named twice, and a block that is not text
// checkText takes, are refused.
func ZshenvVars(block []byte) ([]Var, error) {
	if err := checkText(block, "the block"); err != nil {
		return nil, err
	}
	var vars []Var
	seen := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSuffix(string(block), "\n"), "\n") {
		if !ZshenvLine(l) {
			return nil, errors.New("a line of the block is not a comment, a blank line or a fill line")
		}
		v, ok := parseFill(l)
		if !ok {
			continue
		}
		if seen[v.Name] {
			return nil, errors.New("the block sets a variable twice")
		}
		seen[v.Name] = true
		vars = append(vars, v)
	}
	return vars, nil
}

func isName(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}
