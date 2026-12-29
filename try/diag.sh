#!/bin/bash
# diag.sh STEP ARM: what a change of the version of WSL does to /etc, with sch applied, with the same files from a shell, and with neither
S=/var/tmp/st; mkdir -p $S; A=/etc/alternatives
list() { sudo find /etc /usr/local /root "$HOME" /opt -xdev \( -path "$HOME/.npm" -o -path "$HOME/.cache" -o -path "$HOME/.sudo_as_admin_successful" -o -path /etc/hosts \) -prune -o -printf '%M %u:%g %l %p\n' -type f -exec sha256sum {} + | sort; }
gone() { diff $S/$1 $S/$2 | grep -c '^<'; }
case $1 in
start)
  [ -f $S/alt.tar ] || sudo tar -C / -cpf $S/alt.tar etc/alternatives
  [ "$(ls $A | wc -l)" = "$(sudo tar -tf $S/alt.tar | grep -c '/.')" ] || sudo tar -C / -xpf $S/alt.tar
  list > $S/before
  case $2 in
  sch) sch apply > /dev/null; sudo find /etc /usr/local /root "$HOME" -xdev -newer $S/before -type f ! -path "$HOME/.cache/*" ! -path "$HOME/.sudo*" > $S/files ;;
  shell) while read -r f; do sudo mkdir -p "$(dirname "$f")"; [ -e "$f" ] || { echo "# x" | sudo tee "$f" > /dev/null; echo "$f" >> $S/mine; }; done < <(cat $S/files 2>/dev/null || printf '%s\n' /etc/npmrc /etc/pip.conf /etc/uv/uv.toml /usr/local/etc/npmrc /etc/profile.d/x.sh /root/.yarnrc.yml "$HOME/.npmrc" "$HOME/.yarnrc.yml") ;;
  esac
  list > $S/applied ;;
in1)
  list > $S/in1; n=$(sudo tar -tf $S/alt.tar | grep -c '/.')
  echo "  in WSL 1: list lacks $(gone applied in1); the folder has $n names; read 40 times by ls: $(for i in $(seq 40); do ls $A | wc -l; done | sort | uniq -c | tr '\n' ';' | tr -s ' '); by tar: $(for i in $(seq 40); do sudo tar -C / -cf - etc 2>/dev/null | tar -tf - | grep -c 'alternatives/.'; done | sort | uniq -c | tr '\n' ';' | tr -s ' ')" ;;
back)
  list > $S/back; echo "  back in WSL 2: gone $(gone applied back), of these in $A: $(diff $S/applied $S/back | grep '^<' | grep -c "$A")"
  case $2 in
  sch) sch remove | tail -1 | sed 's/^/  /' ;;
  shell) while read -r f; do sudo rm -f "$f"; done < $S/mine; rm -f $S/mine; sudo rmdir /etc/uv 2>/dev/null ;;
  esac ;;
esac
