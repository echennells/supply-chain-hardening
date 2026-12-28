package gemrc

import (
	"strings"
	"testing"
)

func TestMerge(t *testing.T) {
	two := string(File(2))
	for _, tc := range []struct{ name, in, out, why string }{
		{"empty", "", two, ""},
		{"a usual one", "gem: --no-document\n", "gem: --no-document\n" + two, ""},
		{"no newline at the end", "gem: --no-document", "gem: --no-document\n" + two, ""},
		{"as gem writes it", "---\n:backtrace: true\n:sources:\n- https://rubygems.org/\n- https://gems.example.invalid/\n:verbose: true\n", "---\n:backtrace: true\n:sources:\n- https://rubygems.org/\n- https://gems.example.invalid/\n:verbose: true\n" + two, ""},
		{"CRLF", "gem: --no-document\r\n", "gem: --no-document\r\n" + two, ""},
		{"an own wait", ":cooldown: 7\n", "", "itself"},
		{"an own shorter wait", "gem: -N\n:cooldown: 0\n", "", "itself"},
		{"without the colon", "cooldown: 7\n", "", "itself"},
		{"in quotes", "\":cooldown\": 7\n", "", "itself"},
		{"sch's line", "gem: -N\n" + string(File(7)), "gem: -N\n" + two, ""},
		{"sch's line in the middle", string(File(7)) + "gem: -N\n", "gem: -N\n" + two, ""},
		{"sch's line and an own one", string(File(7)) + ":cooldown: 9\n", "", "itself"},
		{"in a comment", "# :cooldown: 7\n", "# :cooldown: 7\n" + two, ""},
		{"below a key", ":other:\n  :cooldown: 7\n", ":other:\n  :cooldown: 7\n" + two, ""},
		{"a flow mapping", "{gem: --no-document}\n", "", NotAdded},
		{"a list", "- a\n", "", NotAdded},
		{"two documents", "gem: -N\n---\ngem: -N\n", "", NotAdded},
		{"an end mark", "gem: -N\n...\n", "", NotAdded},
		{"text", "hello\n", "", NotAdded},
		{"not UTF-8", "gem: \xff\n", "", NotAdded},
	} {
		got, why := Merge([]byte(tc.in), File(2))
		if tc.why != "" {
			tc.out = tc.in
		}
		if string(got) != tc.out || !strings.Contains(why, tc.why) || (why == "") != (tc.why == "") {
			t.Errorf("%s: %q, %q", tc.name, got, why)
		}
		if again, _ := Merge(got, File(2)); string(again) != string(got) {
			t.Errorf("%s: the second time %q", tc.name, again)
		}
		if tc.why == "" && Days(got) != 2 {
			t.Errorf("%s: reads %d days back", tc.name, Days(got))
		}
	}
}

func TestDays(t *testing.T) {
	for in, want := range map[string]int{
		":cooldown: 2\n": 2, "cooldown: 2": 2, ":cooldown: 2 # days\n": 2, ":cooldown: 2\r\n": 2, ":cooldown: 9\n:cooldown: 1\n": 1,
		"": 0, ":cooldown:\n": 0, ":cooldown: x\n": 0, ":cooldown: -3\n": 0, ":cooldown: 2.5\n": 0, "# :cooldown: 2\n": 0, "{:cooldown: 2}": 0,
	} {
		if got := Days([]byte(in)); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}
