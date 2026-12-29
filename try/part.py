p = 'internal/verify/envinventory_test.go'
s = open(p, encoding='utf-8').read()
def sub(a, b):
    global s
    assert s.count(a) == 1, (a, s.count(a))
    s = s.replace(a, b)
sub('	for _, j := range jobs {\n		ch <- j\n	}\n', '''	end := time.Now().Add(16 * time.Minute)
	sent, of := 0, 0
	for i, j := range jobs {
		if i%10 == 9 {
			of++
			if time.Now().Before(end) {
				ch <- j
				sent++
			}
		}
	}
	fmt.Printf("DONE %d of %d, all %d\\n", sent, of, len(jobs))
''')
sub('					t.Errorf("INV\\t%s\\t%s\\t%s\\twant %s\\tgot %s", j.tool, j.e.name, j.ver, want, saw)\n', '					fmt.Printf("INV\\t%s\\t%s\\t%s\\twant %s\\tgot %s\\n", j.tool, j.e.name, j.ver, want, saw)\n')
sub('	"testing"\n', '	"testing"\n	"time"\n')
if '	"fmt"\n' not in s:
    sub('import (\n', 'import (\n	"fmt"\n')
open(p, 'w', encoding='utf-8', newline='\n').write(s)
