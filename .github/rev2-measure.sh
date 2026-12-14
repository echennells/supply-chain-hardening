#!/bin/bash
# probe: sch verify rows in the runner's own step environment, two commits, from the checkout and from HOME;
# what apply --home-only would write for maven, gradle and nuget with each commit (dry run).
set -u
st=$1; B=$HOME/zzb; O=$HOME/zzo/$st; mkdir -p $O; chmod 755 $B/sch-* 2>/dev/null
PY=/usr/bin/python3
echo "== stage $st on $RUNNER_OS $(uname -m) ImageVersion=${ImageVersion:-?}"
echo "-- env names: $(env | cut -d= -f1 | sort | tr '\n' ' ')"
for t in npm pnpm yarn bun python3 uv poetry go composer bundle cargo mvn gradle java dotnet git node; do p=$(command -v $t); [ -n "$p" ] && echo "   $t -> $p ($(ls -ld "$(dirname "$p")" | awk '{print $1, $3, $4}'))"; done
echo "   JAVA_HOME=${JAVA_HOME:-unset}"
for c in e508715 4645c54; do
  $B/sch-$c apply --home-only --dry-run > $O/dry-$c.txt 2>&1; echo "-- dry-run $c rc=$?: $(grep -icE 'maven|gradle|nuget' $O/dry-$c.txt) lines"; grep -iE 'maven|gradle|nuget|settings.xml|init.d|NuGet.Config' $O/dry-$c.txt | cut -c1-220 | sed 's/^/     /'
done
if [ "$RUNNER_OS" = Linux ] && command -v strace >/dev/null; then
  strace -f -qq -e trace=execve -o $O/apply-execve.txt $B/sch-e508715 apply --home-only > $O/apply.txt 2>&1; echo "-- apply --home-only (e508715, strace) rc=$?"
  echo "   execve by apply: $(grep -oE 'execve\("[^"]*"' $O/apply-execve.txt | sort | uniq -c | tr '\n' ' ' | cut -c1-900)"
else
  $B/sch-e508715 apply --home-only > $O/apply.txt 2>&1; echo "-- apply --home-only (e508715) rc=$?"
fi
tail -4 $O/apply.txt | cut -c1-200
for f in ~/.m2/settings.xml ~/.gradle/init.d/supply-chain-security.gradle ~/.nuget/NuGet/NuGet.Config; do [ -e "$f" ] && echo "   present: $f"; done
for w in ws home; do
  case $w in ws) D=$GITHUB_WORKSPACE;; home) D=$HOME;; esac
  for c in e508715 4645c54; do (cd "$D" && $B/sch-$c verify --json > $O/$w-$c.json 2>$O/$w-$c.err; echo "-- verify $c in $w rc=$?"); (cd "$D" && $B/sch-$c verify > $O/$w-$c.txt 2>&1); done
  $PY -I - $O $w <<'PY'
import json,sys,collections
O,w=sys.argv[1],sys.argv[2]
def load(c):
    t=open(O+"/"+w+"-"+c+".json").read()
    return json.loads(t[t.index("{"):])
a=load("e508715"); b=load("4645c54")
ra={r["protection"]:r for r in a["rows"]}; rb={r["protection"]:r for r in b["rows"]}
for n,j in (("e508715",a),("4645c54",b)):
    c=collections.Counter(r["status"] for r in j["rows"]); print("   [%s %s] result %s counts %s"%(w,n,j.get("result"),dict(c)))
ch=0
for p in sorted(set(ra)|set(rb)):
    sa=ra.get(p,{}).get("status","-"); sb=rb.get(p,{}).get("status","-")
    if sa!=sb:
        ch+=1; print("   CHANGED %-45s 4645c54 %-5s -> e508715 %-5s | %s"%(p,sb,sa,ra.get(p,{}).get("detail","")[:260]))
print("   rows changed:",ch)
for p in sorted(ra):
    if ra[p]["status"]=="GAP" and rb.get(p,{}).get("status")!="GAP": print("   NEW GAP only on e508715:",p)
    if ra[p]["status"]!="OK" and rb.get(p,{}).get("status")=="OK": print("   LOST OK on e508715:",p,ra[p]["status"])
    if "decision 66" in ra[p]["detail"]: print("   D66 ROW:",p,ra[p]["status"],ra[p]["detail"][:200])
for p in ("env unvouched variables","env version-manager selectors","env config-redirect vars","env unreviewed tool variables"):
    if p in ra: print("   e508715 %s: %s %s"%(p,ra[p]["status"],ra[p]["detail"][:600]))
for p in sorted(ra):
    if ra[p]["status"] in ("GAP","WEAK") and not p.startswith("env "): print("   e508715 %s %s: %s"%(ra[p]["status"],p,ra[p]["detail"][:220]))
PY
done
