package npmrc

import (
	"slices"
	"strings"
	"testing"
)

func TestCredentialKeys(t *testing.T) {
	const secret = "SUPER_SECRET_NPM_TOKEN_999"
	in := strings.Join([]string{
		"; //ignored.example/:_authToken=" + secret,
		"# _password=" + secret,
		"registry=https://registry.npmjs.org/",
		"prefix=/usr/local",
		"//corp.example/npm/:_authToken=" + secret,
		"//other.example/:_auth=" + secret,
		"_password=" + secret,
		"keyfile=/etc/ssl/private/npm.key",
		"@corp:registry=https://alice:" + secret + "@npm.corp.example/",
		"https-proxy=http://bob:" + secret + "@proxy.corp.example:8080",
		"registry=https://u:p\\#ss" + secret + "@escaped.corp.example/",
		"proxy[]=\"http:\\/\\/carol:\\u0070" + secret + "@arr.corp.example:3128\"",
		"//scoped.corp.example/:http-proxy=http://dave:" + secret + "@sp.corp.example:8080",
		"empty-token:_authToken=",
		"",
	}, "\n")
	got := CredentialKeys([]byte(in))
	want := []string{
		"_auth",
		"_authToken",
		"_password",
		"https-proxy (URL credentials)",
		"keyfile",
		"proxy (URL credentials)",
		"registry (URL credentials)",
		"scoped http-proxy (URL credentials)",
		"scoped registry (URL credentials)",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CredentialKeys = %v; want %v", got, want)
	}
	for _, k := range got {
		if strings.Contains(k, secret) || strings.Contains(k, "corp.example") || strings.Contains(k, "alice") || strings.Contains(k, "bob") || strings.Contains(k, "carol") || strings.Contains(k, "dave") {
			t.Errorf("secret/host/user leaked in credential label %q", k)
		}
	}
	// CONTROL: clean RHEL/corporate file and slashless query/fragment @ on plain,
	// host:port, and IPv6 authorities return nil (P1R1-4, P1R2-1).
	clean := strings.Join([]string{
		"prefix=/usr/local",
		"registry=https://registry.npmjs.org?email=a@b.example",
		"registry=https://host.example:8443?email=a@b.example",
		"registry=\"https://host.example:8443#a@b.example\"",
		"registry=https://[::1]:8443?email=a@b.example",
		"registry=https://[::1]?email=a@b.example",
		"registry=https://@host.example/",
		"registry=https://@host.example?email=a@b.example",
		"registry=https://@host.example:8443?email=a@b.example",
		"registry=https://foo:bar?baz=1",
		"cafile=/etc/ssl/corp.pem",
		"ignore-scripts=true",
		"",
	}, "\n")
	if got := CredentialKeys([]byte(clean)); len(got) != 0 {
		t.Fatalf("CONTROL clean file: got %v; want empty", got)
	}
	// P1R1-4 & P1R2-1: escaped semicolon, array keys, scoped proxy, and
	// slashless token-as-username URLs with '@' in query/fragment.
	for _, tc := range []struct {
		name, line, want string
	}{
		{"escaped-semi", "registry=https://u:p\\;s@h.example/\n", "registry (URL credentials)"},
		{"registry-array", "registry[]=https://u:p@h.example/\n", "registry (URL credentials)"},
		{"https-proxy-array", "https-proxy[]=http://u:p@h.example/\n", "https-proxy (URL credentials)"},
		{"scoped-reg-array", "@org:registry[]=https://u:p@h.example/\n", "scoped registry (URL credentials)"},
		{"scoped-proxy", "//h.example/:proxy=http://u:p@p.example/\n", "scoped proxy (URL credentials)"},
		{"bracket-key-before-cred", "[x]=1\nregistry=https://u:p@h.example/\n", "registry (URL credentials)"},
		{"token-query-at", "registry=https://ghp_SECRET@host.example?email=a@b.example\n", "registry (URL credentials)"},
		{"token-frag-at-quoted", "registry=\"https://ghp_SECRET@host.example#a@b.example\"\n", "registry (URL credentials)"},
		{"token-frag-at-escaped", "registry=https://ghp_SECRET@host.example\\#a@b.example\n", "registry (URL credentials)"},
		{"leading-at-user-query", "registry=https://@bot:" + secret + "@host.example?foo=1\n", "registry (URL credentials)"},
		{"leading-at-user-frag", "registry=\"https://@bot:" + secret + "@host.example#frag\"\n", "registry (URL credentials)"},
		{"leading-at-only-pass-query", "registry=https://@:" + secret + "@host.example?foo=1\n", "registry (URL credentials)"},
		{"leading-at-token-query", "registry=https://@" + secret + "@host.example?foo=1\n", "registry (URL credentials)"},
		{"leading-at-token-query-at", "registry=https://@" + secret + "@host.example?email=a@b.example\n", "registry (URL credentials)"},
		{"ipv6-empty-brackets", "registry=https://[]:8443?email=a@b.example\n", "registry (URL credentials)"},
		{"ipv6-nonnumeric-port", "registry=https://[::1]:abc?email=a@b.example\n", "registry (URL credentials)"},
		{"multi-colon-escaped-hash", "registry=https://u:p:1234\\#x@host.example/\n", "registry (URL credentials)"},
		{"port-over-65535", "registry=https://host.example:65536?email=a@b.example\n", "registry (URL credentials)"},
		{"port-over-5-digits", "registry=https://u:000080\\#x@host.example/\n", "registry (URL credentials)"},
	} {
		g := CredentialKeys([]byte(tc.line))
		if !slices.Equal(g, []string{tc.want}) {
			t.Errorf("%s: got %v; want [%s]", tc.name, g, tc.want)
		}
		for _, k := range g {
			if strings.Contains(k, secret) || strings.Contains(k, "ghp_SECRET") {
				t.Errorf("%s: secret leaked in label %q", tc.name, k)
			}
		}
	}
}

func TestMergeWithOptionsRemoveBefore(t *testing.T) {
	settings := []byte("; Managed by ansible-supply-chain-security\nignore-scripts=true\nmin-release-age=2\nignore-extension=true\n")
	cases := []struct {
		name string
		in   string
	}{
		{"plain", "before=2099-12-31\nregistry=https://r.example/\n"},
		{"null", "before=null\nregistry=https://r.example/\n"},
		{"env-null", "${X?}before=null\nregistry=https://r.example/\n"},
		{"json-array", "'[\"before\"]'=2099-12-31\nregistry=https://r.example/\n"},
		{"dotted-null", "before.x=null\nregistry=https://r.example/\n"},
		{"array-key", "before[]=2099-12-31\nregistry=https://r.example/\n"},
		{"proto-dotted", "__proto__.before.x=null\nregistry=https://r.example/\n"},
		{"section", "[before]\na=1\n[other]\nkeep=1\n"},
		{"section-dotted", "[before.x]\na=1\n[other]\nkeep=1\n"},
		{"section-env", "[${X?}before]\na=1\n[other]\nkeep=1\n"},
		// P1R1-7 (npm-before-drop-cascade): 2-step escaped-dot cascade targeting before.
		{"cascade-before", "__proto__.before\\.x=null\nbefore.x=1\nregistry=https://r.example/\n"},
	}
	for _, c := range cases {
		// CONTROL: default Merge keeps before with an unsure note (v2 parity).
		rOld, err := Merge([]byte(c.in), true, settings)
		if err != nil {
			t.Fatalf("%s default Merge: %v", c.name, err)
		}
		if slices.Contains(rOld.Removed, "before") {
			t.Errorf("CONTROL %s: default Merge removed before", c.name)
		}
		// RemoveBefore strips it, marks Copy=true, records "removed before".
		r, err := MergeWithOptions([]byte(c.in), true, settings, Options{RemoveBefore: true})
		if err != nil {
			t.Fatalf("%s RemoveBefore: %v", c.name, err)
		}
		if !slices.Contains(r.Removed, "before") || !r.Copy {
			t.Errorf("%s: Removed=%v Copy=%v; want before removed and Copy=true (notes=%q)", c.name, r.Removed, r.Copy, r.Notes)
		}
		body := string(r.Content[r.BlockLen:])
		if c.name == "cascade-before" {
			// dropCascades removes the triggering line (before.x=1); the lone
			// escaped-dot __proto__.before\.x=null does not set top-level before.
			if strings.Contains(body, "before.x=1") {
				t.Errorf("%s: cascade line before.x=1 survived in output:\n%s", c.name, body)
			}
		} else if strings.Contains(body, "before") {
			t.Errorf("%s: before survived in output:\n%s", c.name, body)
		}
		if strings.Contains(c.in, "registry=") && !strings.Contains(body, "registry=https://r.example/\n") {
			t.Errorf("%s: registry line lost:\n%s", c.name, body)
		}
		if strings.Contains(c.in, "keep=1") && !strings.Contains(body, "keep=1\n") {
			t.Errorf("%s: following [other] section lost:\n%s", c.name, body)
		}
	}
	// CONTROL: ignore-extension=false is also removed when block sets ignore-extension=true.
	rExt, err := MergeWithOptions([]byte("ignore-extension=false\nregistry=https://r.example/\n"), true, settings, Options{RemoveBefore: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rExt.Removed, "ignore-extension") || !rExt.Copy {
		t.Errorf("ignore-extension=false not removed: Removed=%v Copy=%v", rExt.Removed, rExt.Copy)
	}
	// CONTROL: a different section [other] with before= is not top-level before.
	rSafe, err := MergeWithOptions([]byte("[other]\nbefore=2099-12-31\n"), true, settings, Options{RemoveBefore: true})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(rSafe.Removed, "before") {
		t.Errorf("CONTROL [other] before was unexpectedly removed")
	}
	// P1R1-11: [before.${X}] has literal top "before" — removed without spurious dynamic note.
	rLitSec, err := MergeWithOptions([]byte("[before.${X}]\na=1\n"), true, settings, Options{RemoveBefore: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rLitSec.Removed, "before") {
		t.Errorf("[before.${X}] not removed: %q", rLitSec.Notes)
	}
	for _, n := range rLitSec.Notes {
		if strings.Contains(n, "expands its key from the environment") {
			t.Errorf("[before.${X}] emitted spurious dynamic note: %q", n)
		}
	}
}

func TestMergeWithOptionsWildcardExcludeWarning(t *testing.T) {
	settings := []byte("; Managed by ansible-supply-chain-security\nignore-scripts=true\nmin-release-age=2\n")
	in := "min-release-age-exclude[]=@private-org/*\nmin-release-age-exclude[]=*\n"
	r, err := MergeWithOptions([]byte(in), true, settings, Options{WarnWildcardExclude: true})
	if err != nil {
		t.Fatal(err)
	}
	warns := 0
	for _, n := range r.Notes {
		if strings.Contains(n, "min-release-age-exclude contains a wildcard glob") {
			warns++
		}
		if strings.Contains(n, "@private-org") {
			t.Errorf("private package pattern leaked into note %q", n)
		}
	}
	if warns != 2 {
		t.Fatalf("got %d wildcard warnings (%q); want 2", warns, r.Notes)
	}
	// P1R1-3: 8 ini.parse-confirmed non-section prefixes & escaped wildcard forms.
	bypassCases := []struct {
		name, in string
	}{
		{"bracket-key", "[x]=1\nmin-release-age-exclude[]=*\n"},
		{"leading-space-sec", " [sec]\nmin-release-age-exclude[]=*\n"},
		{"sec-with-comment", "[sec] ; comment\nmin-release-age-exclude[]=*\n"},
		{"sec-trailing-text", "[sec]foo\nmin-release-age-exclude[]=*\n"},
		{"cr-bracket-key", "[x]=1\rmin-release-age-exclude[]=*\n"},
		{"json-unicode-star", "min-release-age-exclude[]=\"\\u002a\"\n"},
		{"json-scoped-unicode", "min-release-age-exclude[]=\"@private-org/\\u002a\"\n"},
		{"escaped-hash-star", "min-release-age-exclude[]=foo\\#*\n"},
	}
	for _, bc := range bypassCases {
		rb, err := MergeWithOptions([]byte(bc.in), true, settings, Options{WarnWildcardExclude: true})
		if err != nil {
			t.Fatalf("%s: %v", bc.name, err)
		}
		found := false
		for _, n := range rb.Notes {
			if strings.Contains(n, "min-release-age-exclude contains a wildcard glob") {
				found = true
			}
			if strings.Contains(n, "@private-org") {
				t.Errorf("%s leaked pattern in %q", bc.name, n)
			}
		}
		if !found {
			t.Errorf("%s: missed wildcard warning; notes=%q", bc.name, rb.Notes)
		}
	}
	// CONTROL: a real [section] hides keys nested under it.
	rSec, err := MergeWithOptions([]byte("[real]\nmin-release-age-exclude[]=*\n"), true, settings, Options{WarnWildcardExclude: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range rSec.Notes {
		if strings.Contains(n, "wildcard") {
			t.Errorf("CONTROL inside [real] warned: %q", n)
		}
	}
	// CONTROL: exact package exclusion produces zero warnings.
	rExact, err := MergeWithOptions([]byte("min-release-age-exclude[]=lodash\n"), true, settings, Options{WarnWildcardExclude: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range rExact.Notes {
		if strings.Contains(n, "wildcard") {
			t.Errorf("CONTROL exact exclude warned: %q", n)
		}
	}
}

func FuzzCredentialKeys(f *testing.F) {
	allowed := map[string]bool{
		"_auth":                                true,
		"_authToken":                           true,
		"_password":                            true,
		"keyfile":                              true,
		"registry (URL credentials)":           true,
		"proxy (URL credentials)":              true,
		"https-proxy (URL credentials)":        true,
		"http-proxy (URL credentials)":         true,
		"scoped registry (URL credentials)":    true,
		"scoped proxy (URL credentials)":       true,
		"scoped https-proxy (URL credentials)": true,
		"scoped http-proxy (URL credentials)":  true,
	}
	seeds := []string{
		"",
		"; //ignored.example/:_authToken=SECRET\n",
		"//corp.example/:_authToken=SECRET\n_password=SECRET\nkeyfile=/etc/k\n",
		"registry=https://@bot:TOK@host.example?foo=1\n",
		"registry=\"https://@bot:TOK@host.example#frag\"\n",
		"registry=https://ghp_TOK@host.example?email=a@b.example\n",
		"registry=https://host.example:8443?email=a@b.example\n",
		"registry=https://[::1]:8443?email=a@b.example\n",
		"registry=https://u:p\\#ss@host.example/\n",
		"proxy[]=\"http:\\/\\/u:\\u0070@host.example:3128\"\n",
		"//h.example/:http-proxy=http://u:p@p.example:8080\n",
		"[sec]\nmin-release-age-exclude[]=@priv/*\n",
		"min-release-age-exclude[]=\"\\u002a\"\n",
		"registry=https://@host.example:8443?email=a@b.example\n",
		"registry=" + strings.Repeat("[", 100) + "\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		got := CredentialKeys(in)
		got2 := CredentialKeys(in)
		if !slices.Equal(got, got2) {
			t.Fatalf("CredentialKeys non-deterministic: %v vs %v", got, got2)
		}
		for i, lbl := range got {
			if !allowed[lbl] {
				t.Fatalf("unexpected credential label %q (possible secret leak) for %q", lbl, in)
			}
			if i > 0 && got[i-1] >= lbl {
				t.Fatalf("CredentialKeys not strictly sorted/deduped: %v", got)
			}
		}
		lines := WildcardExcludeLines(in)
		for i, ln := range lines {
			if ln < 1 {
				t.Fatalf("WildcardExcludeLines returned invalid line %d for %q", ln, in)
			}
			if i > 0 && lines[i-1] >= ln {
				t.Fatalf("WildcardExcludeLines not strictly sorted/deduped: %v", lines)
			}
		}
	})
}

func TestEffectiveIgnoreScriptsAndProjectOverrides(t *testing.T) {
	if v, ok := EffectiveIgnoreScripts([]byte("# ignore-scripts=true\nignore-scripts=false\n")); !ok || v {
		t.Fatalf("commented true + false: got (%v, %v); want (false, true)", v, ok)
	}
	if v, ok := EffectiveIgnoreScripts([]byte("\xef\xbb\xbf; c\rignore-scripts=true\n")); !ok || !v {
		t.Fatalf("BOM + lone CR true: got (%v, %v); want (true, true)", v, ok)
	}
	if v, ok := EffectiveIgnoreScripts([]byte("ignore-scripts=true\nno-ignore-scripts\n")); !ok || v {
		t.Fatalf("no-ignore-scripts override: got (%v, %v); want (false, true)", v, ok)
	}
	if _, ok := EffectiveIgnoreScripts([]byte("${KEY}=false\nignore-scripts=true\n")); ok {
		t.Fatal("dynamic key should fail closed")
	}
	if _, ok := EffectiveIgnoreScripts([]byte("ignore-scripts=false\nignore-scripts[]=true\n")); ok {
		t.Fatal("array ignore-scripts[] should fail closed")
	}
	if _, ok := EffectiveIgnoreScripts([]byte("ignore-scripts=true\n[\"\\u0069gnore-scripts\"]\nx=1\n")); ok {
		t.Fatal("JSON-escaped [ignore-scripts] section header should fail closed")
	}

	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"lone CR", "; harmless\rignore-scripts=false\n", "ignore-scripts"},
		{"BOM", "\xef\xbb\xbfignore-scripts=false\n", "ignore-scripts"},
		{"json escape", "\"ignore\\u002dscripts\"=false\n", "ignore-scripts"},
		{"bare before", "before\n", "before"},
		{"bare no-ignore-scripts", "no-ignore-scripts\n", "no-ignore-scripts"},
		{"section before", "[before]\nx=1\n", "before"},
		{"wildcard exclude", "min-release-age-exclude[]=@priv/*\n", "min-release-age-exclude(*)"},
		{"single pkg exclude", "min-release-age-exclude[]=evil-pkg\n", "min-release-age-exclude"},
	} {
		keys, unc := ScanProjectOverrides([]byte(tc.in))
		if !slices.Contains(keys, tc.want) && !unc {
			t.Errorf("%s: got keys=%v unc=%v; want %q or uncertain", tc.name, keys, unc, tc.want)
		}
	}
	if _, unc := ScanProjectOverrides([]byte("${DYN}=1\n")); !unc {
		t.Fatal("dynamic key must set uncertain=true")
	}
	if keys, unc := ScanProjectOverrides([]byte("save-exact=true\nfund=false\n")); len(keys) != 0 || unc {
		t.Fatalf("harmless project .npmrc flagged: keys=%v unc=%v", keys, unc)
	}
}

// The names that ini files under a setting although they begin with
// __proto__ (MEASURED, npm 11.19.1), and lines that npm or Deno skips.
func TestOddSpellings(t *testing.T) {
	const own = "ignore-scripts=true\nmin-release-age=2\n"
	for _, line := range []string{"__proto__.ignore-scripts.x=null", "[__proto__.ignore-scripts.x]"} {
		if v, ok := EffectiveIgnoreScripts([]byte(own + line + "\n")); ok {
			t.Errorf("%s: %v, want no answer", line, v)
		}
	}
	for _, line := range []string{"__proto__.min-release-age.x=null", "[__proto__.min-release-age.x]", "min-release-age.x=null"} {
		if n, ok := UserWaitDays([]byte(own + line + "\n")); ok {
			t.Errorf("%s: %d days, want no answer", line, n)
		}
	}
	block, err := Merge(nil, false, []byte("; Managed by x\n__proto__.before.x=null\n[__proto__.registry.x]\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{"plain": "__proto__.before.x=null\n[__proto__.registry.x]\n", "in a block with a good self-check": string(block.Content)} {
		if keys, _ := ScanProjectOverrides([]byte(in)); !slices.Contains(keys, "before") || !slices.Contains(keys, "registry") {
			t.Errorf("%s: %v", name, keys)
		}
	}
	block, err = Merge([]byte("fund=false\n"), true, []byte("; Managed by x\nignore-scripts=true\nmin-release-age=2\n"))
	if err != nil {
		t.Fatal(err)
	}
	if keys, unsure := ScanProjectOverrides(block.Content); unsure || slices.Contains(keys, "before") {
		t.Errorf("sch's own block: %v, %v", keys, unsure)
	}
	for in, want := range map[string][2]int{ // npm, Deno
		"min-release-age=2\n": {2, 2}, "x=1\n; y\r\nmin-release-age = 2 ; z\r\n": {2, 2}, "\"min-release-age\"=\"2\"\n": {2, 2}, string(block.Content): {2, 2},
		string(block.Content) + "min-release-age=7\n": {7, 7}, "\ufeff; c\nmin-release-age=2\n": {2, 2},
		"\ufeffmin-release-age=2\n": {2, 0}, "; c\rmin-release-age=2\n": {2, 0}, "min-release-age=2.0\n": {2, 0}, "\"min\\u002drelease-age\"=2\n": {2, 0},
		"min-release-age=2\u2028\n": {0, 0}, "min-release-age=2\n; \x00\n": {0, 0}, "[x]\nmin-release-age=2\n": {0, 0}, "min-release-age=2\nmin-release-age=0\n": {0, 0},
	} {
		n, _ := UserWaitDays([]byte(in))
		d, _ := DenoWaitDays([]byte(in))
		if got := [2]int{n, d}; got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}
