from pathlib import Path

p = Path("internal/trust/trust.go")
s = p.read_text(encoding="utf-8")
old = """			if want == wantExec {
				if err := checkExecLeaf("""
new = """			if addOnlyOnWay && executable(c, info) {
				if _, err := r.statJudge(cur, p); err != nil {
					return nil, "", err
				}
			}
			if want == wantExec {
				if err := checkExecLeaf("""
assert s.count(old) == 1
p.write_text(s.replace(old, new), encoding="utf-8", newline="\n")
