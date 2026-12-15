#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GNOROOT="${GNOROOT:-${ROOT}/../gno}"
export PATH="/usr/local/go/bin:${HOME}/go/bin:$PATH"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/gnosight-gnoroot.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT
export GNOHOME="$TMP_ROOT/gnohome"
mkdir -p "$GNOHOME/pkg/mod/gno.land/p" "$GNOHOME/pkg/mod/gno.land/r"

mkdir -p "$TMP_ROOT/examples/gno.land/p/ltzmaxwell" "$TMP_ROOT/examples/gno.land/r/ltzmaxwell"
touch "$TMP_ROOT/gnowork.toml"
ln -s "$GNOROOT/gnovm" "$TMP_ROOT/gnovm"
cp -R "$GNOROOT/examples/gno.land/p/nt" "$TMP_ROOT/examples/gno.land/p/nt"
cp -R "$GNOROOT/examples/gno.land/p/moul" "$TMP_ROOT/examples/gno.land/p/moul"
cp -R "$GNOROOT/examples/gno.land/p/onbloc" "$TMP_ROOT/examples/gno.land/p/onbloc"
cp -R "$ROOT/contracts/examples/gno.land/r/ltzmaxwell/gnosight" "$TMP_ROOT/examples/gno.land/r/ltzmaxwell/gnosight"

PKGS=(
  "examples/gno.land/r/ltzmaxwell/gnosight/registry"
  "examples/gno.land/r/ltzmaxwell/gnosight/bounties"
)

for rel in "${PKGS[@]}"; do
  dir="$TMP_ROOT/$rel"
  if [ -f "$dir/gnomod.toml" ]; then
    echo "==> gno lint $rel"
    (cd "$dir" && gno lint -root-dir "$TMP_ROOT" .)
    echo "==> gno test $rel"
    (cd "$dir" && gno test -v -root-dir "$TMP_ROOT" .)
  fi
done
