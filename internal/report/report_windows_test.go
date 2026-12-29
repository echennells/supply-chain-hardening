package report

import "testing"

func TestQuotePath(t *testing.T) {
	for p, want := range map[string]string{
		"/C/Users/ann/.npmrc":     `C:\Users\ann\.npmrc`,
		"/C/Users/Jo Test/.npmrc": `C:\Users\Jo Test\.npmrc`,
		"/C/Users/Jörg Test/x":    `"C:\\Users\\J\u00f6rg Test\\x"`,
	} {
		if got := quotePath(p); got != want {
			t.Errorf("%q is written %s, want %s", p, got, want)
		}
	}
}
