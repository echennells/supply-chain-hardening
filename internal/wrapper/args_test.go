package wrapper

import (
	"slices"
	"strings"
	"testing"
)

func TestArguments(t *testing.T) {
	for _, tt := range []struct {
		name, in, want string
		sfw            bool
	}{
		{"bun", "run file.ts", "--no-install run file.ts", false},
		{"bun", "--cwd install run x", "--no-install --cwd install run x", false},
		{"bun", "-- install", "--no-install -- install", false},
		{"bun", "--cwd . add foo", "--cwd . add foo", false},
		{"bun", "x foo", "x --no-install foo", false},
		{"bunx", "foo -- rm", "--no-install foo -- rm", false},
		{"bunx", "--version", "--version", false},
		{"composer", "-d run install", "--no-plugins --no-scripts -d run install", false},
		{"composer", "run-script build", "--no-plugins run-script build", false},
		{"composer", "-d ./app test", "--no-plugins -d ./app run-script test", false},
		{"composer", "--version", "--no-plugins --no-scripts --version", false},
		{"composer", "req x", "REFUSE", false},
		{"deno", "-L debug run file", "-L debug run --minimum-dependency-age=P3D file", false},
		{"deno", "run --minimum-dependency-age=P4D file", "run --minimum-dependency-age=P4D file", false},
		{"deno", "run --minimum-dependency-age 4260 file", "run --minimum-dependency-age 4260 file", false},
		{"deno", "run --minimum-dependency-age=P1D file", "REFUSE", false},
		{"deno", "x foo -- --allow-scripts", "x --ignore-scripts --minimum-dependency-age=P3D foo -- --allow-scripts", false},
		{"deno", "x --allow-scripts foo", "REFUSE", false},
		{"deno", "x --ignore-scripts=foo x", "REFUSE", false},
		{"deno", "main.ts x", "--minimum-dependency-age=P3D main.ts x", false},
		{"deno", "npm:tool", "--minimum-dependency-age=P3D npm:tool", false},
		{"deno", "info lib.ts", "info --minimum-dependency-age=P3D lib.ts", false},
		{"deno", "check a.ts", "check --minimum-dependency-age=P3D a.ts", false},
		{"deno", "fmt file", "fmt file", false},
		{"cargo", "+nightly --color always b", "+nightly --color always b --locked", true},
		{"cargo", "install foo", "install --locked foo", true},
		{"cargo", "test -- --locked", "test --locked -- --locked", true},
		{"cargo", "fetch --frozen", "fetch --frozen", true},
		{"cargo", "check --locked", "check --locked", true},
		{"cargo", "generate-lockfile", "generate-lockfile", true},
		{"cargo", "update", "update", true},
		{"cargo", "--version", "--version", false},
		{"npm", "--registry run install", "--registry run install", true},
		{"npm", "ci", "ci", true},
		{"npm", "config get registry", "config get registry", false},
		{"npm", "--version", "--version", false},
		{"pip", "install foo", "REFUSE", false},
		{"pip3", "install foo", "REFUSE", false},
	} {
		t.Run(tt.name+" "+tt.in, func(t *testing.T) {
			in := strings.Fields(tt.in)
			before := slices.Clone(in)
			for _, intel := range []string{"sfw", "none"} {
				p := Policy{Hours: 71, Intel: intel}
				got, proxy, err := p.arguments(tt.name, in)
				if (err != nil) != (tt.want == "REFUSE") || (err == nil && !slices.Equal(got, strings.Fields(tt.want))) || proxy != (tt.sfw && intel == "sfw") || !slices.Equal(in, before) {
					t.Fatalf("%s: %q proxy=%v err=%v, want %q", intel, got, proxy, err, tt.want)
				}
			}
		})
	}
}

func TestPolicy(t *testing.T) {
	p := Policy{Hours: 48, Intel: "sfw", Firewall: "/opt/bin/sfw"}
	if got, err := Parse([]byte(p.Marshal())); err != nil || p != got {
		t.Fatal(got, err)
	}
	for _, bad := range []Policy{{Hours: 0, Intel: "none"}, {Hours: 48, Intel: "sfw"}, {Hours: 48, Intel: "none", Firewall: "/bin/sfw"}, {Hours: 48, Intel: "sfw", Firewall: "./sfw"}, {Hours: 48, Intel: "sfw", Firewall: "/bin/../sfw"}, {Hours: 48, Intel: "other"}} {
		if _, err := Parse([]byte(bad.Marshal())); err == nil {
			t.Fatal(bad)
		}
	}
	if got := Unwrapped("/home/u/.sch/bin:/usr/bin:/home/u/.sch/bin/:/bin", "/home/u"); got != "/usr/bin:/bin" {
		t.Fatal(got)
	}
}
