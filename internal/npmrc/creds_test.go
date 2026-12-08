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
		"scoped registry (URL credentials)",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CredentialKeys = %v; want %v", got, want)
	}
	for _, k := range got {
		if strings.Contains(k, secret) || strings.Contains(k, "corp.example") || strings.Contains(k, "alice") || strings.Contains(k, "bob") {
			t.Errorf("secret/host/user leaked in credential label %q", k)
		}
	}
	// CONTROL: clean RHEL/corporate file without credentials returns nil.
	clean := "prefix=/usr/local\nregistry=https://registry.npmjs.org/\ncafile=/etc/ssl/corp.pem\nignore-scripts=true\n"
	if got := CredentialKeys([]byte(clean)); len(got) != 0 {
		t.Fatalf("CONTROL clean file: got %v; want empty", got)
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
		if strings.Contains(body, "before") {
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
