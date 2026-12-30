package winvars

import "testing"

func TestText(t *testing.T) {
	for _, c := range []struct {
		v    Value
		want string
	}{
		{Of("A", "48 hours"), "48 hours"},
		{Of("A", "ä€😀"), "ä€😀"},
		{Of("A", ""), ""},
		{Value{"A", Expand, Of("", "%B%").Data}, "%B%"},
		{Value{"A", Text, []byte("a\x00b\x00")}, "ab"},                // no zero at the end
		{Value{"A", Text, []byte("a\x00\x00\x00b\x00\x00\x00")}, "a"}, // one in the middle
		{Value{"A", Text, []byte("a\x00b")}, "a"},                     // half a character
		{Value{"A", 4, []byte{7, 0, 0, 0}}, ""},                       // a number is no variable
	} {
		if got := c.v.Text(); got != c.want {
			t.Errorf("%v: %q, want %q", c.v, got, c.want)
		}
	}
	all := []Value{Of("Path", "x"), Of("pnpm_config_a", "1")}
	if v := Find(all, "PNPM_CONFIG_A"); v == nil || v.Name != "pnpm_config_a" || Find(all, "pnpm_config") != nil {
		t.Errorf("found %v", v)
	}
	if a := Of("A", "1"); a.Same(Of("a", "1")) || a.Same(Value{"A", Expand, a.Data}) || !a.Same(Of("A", "1")) {
		t.Error("two values are the same with their name, type and bytes, and only then")
	}
}
