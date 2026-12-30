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
		{"sch's line with other line ends", "gem: -N\r\n" + strings.ReplaceAll(string(File(7)), "\n", "\r\n"), "gem: -N\r\n" + two, ""},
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

// What RubyGems 4.1.4 reads (MEASURED with Gem::ConfigFile). Days may say less
// for a file that sch does not read whole, never more.
func TestDaysAsRubyGems(t *testing.T) {
	for in, gems := range map[string]int{
		"\":cooldown\": 7\n": 7, "':cooldown': 7\n": 7, "\"cooldown\": 7\n": 7, ":cooldown : 7\n": 7, ":cooldown: +7\n": 7, ":cooldown: 010\n": 10,
		":cooldown: 0\ncooldown: 7\n": 7, ":cooldown: 7\ncooldown: 0\n": 0, "cooldown: 7\n:cooldown: 0\n": 0, ":cooldown: 0\n:cooldown: 7\n": 7,
		":cooldown: 7 # c\r:cooldown: 0\n": 7, ":verbose: true\r...\n:cooldown: 2\n": 2, ":cooldown: 7 # c\u2028:cooldown: 0\n": 7,
		":gem: \"foo\n:cooldown: 7\n  bar\"\n": 7, ":gem: 'foo\n:cooldown: 7\n  bar'\n": 7, ":gem: \"foo\n:cooldown: 7\n": 7, ":gem: |\n  a\n:cooldown: 7\n": 7, ":gem: it's\n:cooldown: 7\n": 7,
	} {
		if got := Days([]byte(in)); got != gems {
			t.Errorf("%q: %d, RubyGems reads %d", in, got, gems)
		}
	}
	for in, gems := range map[string]int{
		":verbose: true\n...\n:cooldown: 2\n": 0, ":verbose: true\n---\n:cooldown: 2\n": 0, ":gem: \"foo\n  :cooldown: 7\n  bar\"\n": 0, ":x: {a: 1,\n:cooldown: 7\n}\n": 0,
		":a: b\u0085:cooldown: 7\n": 0, ":a: &a\n  :cooldown: 0\n<<: *a\n": 0, "--- {:cooldown: 7}\n": 0, ":x: &a 1\n:cooldown: *a\n": 1,
		":cooldown: 7 days\n": 0, ":cooldown: 0x7\n": 0, ":cooldown: 7.0\n": 0, ":cooldown: 7#c\n": 0, ":cooldown: !!str 7\n": 0, ":cooldown:\n  7\n": 7, ":cooldown: \"7\"\n": 7,
	} {
		if got := Days([]byte(in)); got > gems {
			t.Errorf("%q: %d, RubyGems reads %d", in, got, gems)
		}
	}
}
