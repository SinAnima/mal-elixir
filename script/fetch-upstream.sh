#!/usr/bin/env bash
# Fetch the Stage 00 pins recorded in docs/UPSTREAM.md.
# Checkouts live in upstream/ and are gitignored. This script does not
# vendor those trees into the MAL package.

set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
dest="$root/upstream"
mkdir -p "$dest"

# name|url|sha
pins=(
  "mal-toolbox|https://github.com/mal-lang/mal-toolbox.git|ed7206e4c3c2322913a9479546755d93f8a7f06d"
  "tree-sitter-mal|https://github.com/mal-lang/tree-sitter-mal.git|54464d15d7a7e25af69f88e1ce26e96c56bef812"
  "mal-simulator|https://github.com/mal-lang/mal-simulator.git|e416f83da2bfa9a34a3344672ac121193f6a71f7"
  "mal-specification|https://github.com/mal-lang/mal-specification.git|9193e3c5ecccea225ed2b93adbaf0be53102f3ce"
  "mal-langspec|https://github.com/mal-lang/mal-langspec.git|526b707a1ad8abf89ac08ecc6e34efa6a773a555"
  "malc|https://github.com/mal-lang/malc.git|290b1c4b8cbae37361b2afbb61155fa987243269"
  "malcompiler|https://github.com/mal-lang/malcompiler.git|b8bf5e803470974b2815862a64b300a18e0dde8b"
  "mal-lib|https://github.com/mal-lang/mal-lib.git|5beb3472a2bfb796a47a0ced4c7b40c86f296cd6"
  "exampleLang|https://github.com/mal-lang/exampleLang.git|3c773b42af67b39c6962245bb05e46ccb5e8b153"
  "coreLang|https://github.com/mal-lang/coreLang.git|3d783d28784c628b1d0a11f2416e556db5123bc8"
  "pytm|https://github.com/OWASP/pytm.git|5c0ecddb0c17686f9efc8dd1fa4211e4461fe2fe"
  "ex_datalog|https://github.com/AnimaLogica/ex_datalog.git|cb6c48c34ec601575458df8716b2764b9b265431"
  "navigator|https://github.com/canada-ca/navigator.git|e79eadf540ed08b8efdf8926b44e2c49a181d505"
)

fetch_one() {
  local name="$1"
  local url="$2"
  local sha="$3"
  local dir="$dest/$name"

  if [[ ! -d "$dir/.git" ]]; then
    rm -rf "$dir"
    git clone --filter=blob:none --no-checkout "$url" "$dir"
  fi

  git -C "$dir" fetch --depth 1 origin "$sha"
  git -C "$dir" checkout --detach --force "$sha"

  local actual
  actual="$(git -C "$dir" rev-parse HEAD)"
  if [[ "$actual" != "$sha" ]]; then
    echo "pin mismatch for $name: expected $sha, got $actual" >&2
    exit 1
  fi

  echo "$name $actual"
}

for pin in "${pins[@]}"; do
  IFS='|' read -r name url sha <<<"$pin"
  fetch_one "$name" "$url" "$sha"
done
