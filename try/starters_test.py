package probe

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Prints what the starters in some folders name, and whether sch would start them.
func TestListStarters(t *testing.T) {
	r, err := trust.System()
	if err != nil {
		t.Fatal(err)
	}
	search := toolSearch{r: r, pol: trust.User(unix.Geteuid()), rootHost: "/"}
	tilde := regexp.MustCompile(`(?i)%~[a-z]*[0-9*][^ %"]*|\b[a-z]:[\\/][^ ;"]*`)
	for _, dir := range strings.Split(os.Getenv("STARTERS"), ";") {
		for _, pattern := range []string{"*.cmd", "*.bat"} {
			files, _ := filepath.Glob(filepath.Join(dir, pattern))
			for _, f := range files {
				data, _ := os.ReadFile(f)
				own := unix.FromNative(f)
				h, err := r.OpenFile(own, search.pol)
				verdict := ""
				if err != nil {
					verdict = "file refused: " + err.Error()
				} else {
					verdict = fmt.Sprint("parts ours: ", search.partsOurs(own, h))
					h.Close()
				}
				seen := map[string]bool{}
				var names []string
				for _, m := range tilde.FindAllString(string(data), -1) {
					if !seen[m] && len(names) < 14 {
						seen[m] = true
						names = append(names, m)
					}
				}
				fmt.Printf("STARTER %s | %s | %q\n", f, verdict, names)
			}
		}
	}
}
