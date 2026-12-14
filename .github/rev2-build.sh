#!/bin/bash
# probe: build sch at two commits (go1.25.x, -trimpath, CGO off), native and cross.
set -u
W=$GITHUB_WORKSPACE; B=$HOME/zzb; mkdir -p $B/out
go version
for c in e508715 4645c54; do
  git -C "$W" worktree add -q "$B/src-$c" $c || exit 1
  for t in darwin/arm64 linux/amd64; do
    (cd "$B/src-$c" && CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -o "$B/sch-$c-${t%/*}-${t#*/}" ./cmd/sch) || exit 1
    echo "built $c $t $(shasum -a 256 "$B/sch-$c-${t%/*}-${t#*/}" | cut -d' ' -f1)"
  done
  case "$RUNNER_OS" in macOS) cp "$B/sch-$c-darwin-arm64" "$B/out/sch-$c";; Linux) cp "$B/sch-$c-linux-amd64" "$B/out/sch-$c";; esac
done
ls -l $B/out
