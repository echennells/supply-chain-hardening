#!/bin/bash
# diag.sh STEP ARM MNT: which names of the whole system are gone after a change of the version of WSL
S=/var/tmp/st; mkdir -p $S; M=$3
names() { sudo find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /tmp -o -path /var/tmp -o -path /mnt -o -path /dev -o -path /var/log -o -path /var/cache \) -prune -o -print | sort; }
where() { sed 's,/[^/]*$,,' | sort | uniq -c | sort -rn | head -6 | awk '{printf "%s %s; ", $1, $2}'; }
case $1 in
start)
  touch $S/mark; sleep 1
  case $2 in
  sch) sch apply > /dev/null; sudo find /etc /usr/local /root "$HOME" /var/lib/supply-chain-hardening -xdev -newer $S/mark \( -type f -o -type l \) ! -path "$HOME/.cache/*" ! -path "$HOME/.sudo*" > $S/files; sudo tar -C / --numeric-owner -cpf $M/files.tar -T $S/files 2>/dev/null; echo "  files: $(wc -l < $S/files)" ;;
  home) sch apply --home-only > /dev/null ;;
  preflight) sch preflight > /dev/null; sudo true ;;
  copy) sudo tar -C / --numeric-owner -xpf $M/files.tar; echo "  files: $(tar -tf $M/files.tar | wc -l)" ;;
  esac
  names > $S/applied; sync ;;
in1) names > $S/in1; echo "  in WSL 1: gone $(comm -23 $S/applied $S/in1 | wc -l): $(comm -23 $S/applied $S/in1 | where)" ;;
back)
  names > $S/back; echo "  back in WSL 2: gone $(comm -23 $S/applied $S/back | wc -l): $(comm -23 $S/applied $S/back | where)"
  comm -23 $S/applied $S/back | grep alternatives | tr '\n' ' ' | cut -c1-300
  tar -tf $M/export.tar | sed 's,^\./,/,; s,^\([^/]\),/\1,; s,/$,,' | sort > $S/export; echo "  gone, but in an export of WSL 1 just before: $(comm -23 $S/applied $S/back | comm -12 - $S/export | wc -l)"
  sleep 8; names > $S/later; echo "  8 seconds later: gone $(comm -23 $S/applied $S/later | wc -l); packages changed since the start: $(sudo find /var/lib/dpkg -newer $S/mark -type f | wc -l)" ;;
esac
