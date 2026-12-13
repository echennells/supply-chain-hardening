//go:build linux || darwin

package verify

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// notConfirmedSections is every reason sch verify gives for not confirming a
// protection, by its section of NotConfirmedDoc (decision 56).
var notConfirmedSections = []string{docToolChangeable, docToolNotJudged, docHome, docMount, docNoVersion,
	docCorepackNoCache, docCorepackDistrust, docHomeGroup, docRootNoTools}

// githubAnchor is the anchor GitHub gives a heading: lower case, every
// character but a letter, a digit, a space, "-" and "_" dropped, each space
// a "-".
func githubAnchor(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

// Every section a row can name is a heading of the doc, and every link the
// doc makes to itself lands on one.
func TestNotConfirmedDocHasEverySection(t *testing.T) {
	b, err := os.ReadFile("../../" + NotConfirmedDoc)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if h, ok := strings.CutPrefix(l, "## "); ok {
			have[githubAnchor(h)] = true
		}
	}
	for _, s := range notConfirmedSections {
		if !have[s] {
			t.Errorf("%s has no section %q (headings: %v)", NotConfirmedDoc, s, have)
		}
	}
	text := strings.ReplaceAll(string(b), "\n", " ")
	for _, part := range strings.Split(text, "](#")[1:] {
		if a, _, _ := strings.Cut(part, ")"); !have[a] {
			t.Errorf("%s links to #%s, which is no heading", NotConfirmedDoc, a)
		}
	}
}

// explainedIn is the explained_in the JSON report gives protection's row.
func explainedIn(t *testing.T, rep Report, protection string) string {
	t.Helper()
	var jb bytes.Buffer
	if err := FormatJSON(&jb, rep); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(jb.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, row := range doc.Rows {
		if row["protection"] == protection {
			s, _ := row["explained_in"].(string)
			return s
		}
	}
	t.Fatalf("JSON has no row %q", protection)
	return ""
}

// assertExplained: protection's row names section in its detail, its
// explained_in and the JSON report's, and the table's footer names the doc;
// section "" is a row that names none.
func assertExplained(t *testing.T, name string, rep Report, protection, section string) {
	t.Helper()
	row := findRow(t, rep, protection)
	want := ""
	if section != "" {
		want = NotConfirmedDoc + "#" + section
	}
	if row.ExplainedIn != want || explainedIn(t, rep, protection) != want {
		t.Errorf("%s: %s explained_in = %q (JSON %q); want %q", name, protection, row.ExplainedIn, explainedIn(t, rep, protection), want)
	}
	if section != "" && !strings.HasSuffix(row.Detail, " (explained in "+want+")") {
		t.Errorf("%s: %s detail does not end naming %s: %s", name, protection, want, row.Detail)
	}
	if section == "" && strings.Contains(row.Detail, NotConfirmedDoc) {
		t.Errorf("%s: %s names the doc: %s", name, protection, row.Detail)
	}
	var tb bytes.Buffer
	FormatTable(&tb, rep, FormatOptions{})
	if footer := strings.Contains(tb.String(), NotConfirmedDoc); footer != (rep.Explained() > 0) || (section != "" && !footer) {
		t.Errorf("%s: the table's footer names the doc: %v, with %d row(s) that do", name, footer, rep.Explained())
	}
}

// Decision 41's second reason: a tool that gives no version. Its rows name
// their section; CONTROL: with a version, they name none.
func TestNoVersionRowsNameTheDoc(t *testing.T) {
	testfs.RequireRoot(t)
	for _, c := range []struct {
		version, section string
	}{{"", docNoVersion}, {"11.12.1\n", ""}} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/local/bin")
		tr.File("/usr/local/bin/npm", "\x7fELF", 0, 0, 0o755)
		rep := userRun(t, tr, map[string]string{"PATH": "/usr/local/bin"}, func(bin string, env []string, args ...string) (string, bool) {
			if strings.Join(args, " ") == "--version" {
				return c.version, true
			}
			return "", true
		})
		assertExplained(t, "npm version "+strings.TrimSpace(c.version), rep, "npm age gate", c.section)
	}
}
