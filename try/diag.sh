#!/bin/bash
# diag.sh STEP: the whole list of what sch could change, kept for each step
mkdir -p /var/tmp/st
list() { sudo find /etc /usr/local /root "$HOME" /opt -xdev \( -path "$HOME/.npm" -o -path "$HOME/.cache" -o -path "$HOME/.sudo_as_admin_successful" -o -path /usr/local/lib/node_modules \) -prune -o -printf '%M %u:%g %l %p\n' -type f -exec sha256sum {} + | sort; sudo ls /var/lib/supply-chain-hardening 2>&1; }
cmp2() { echo "--- $1 and $2"; diff /var/tmp/st/$1 /var/tmp/st/$2 | cut -c1-200 | head -20; }
lost() { echo "  $1 to $2: $(diff /var/tmp/st/$1 /var/tmp/st/$2 | grep -c '^<') gone, $(diff /var/tmp/st/$1 /var/tmp/st/$2 | grep -c '^>') new; gone: $(diff /var/tmp/st/$1 /var/tmp/st/$2 | grep '^<' | awk '{print $NF}' | head -4 | tr '\n' ' ')"; }
case $1 in
before) list > /var/tmp/st/before ;;
apply) sch apply > /dev/null; echo "apply $?"; list > /var/tmp/st/applied ;;
in1) uname -r; list > /var/tmp/st/in1; lost applied in1 ;;
back) uname -r; list > /var/tmp/st/back; lost applied back; sch remove | tail -1; list > /var/tmp/st/after; lost before after ;;
esac
