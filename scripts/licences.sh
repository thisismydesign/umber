#!/usr/bin/env bash
# Prints the licences of the crates that are linked into the binary.
set -euo pipefail
cd "$(dirname "$0")/.."

target=$(rustc -vV | sed -n 's/^host: //p')
linked=$(cargo tree --offline --locked --edges normal --target "$target" --package ferrumbase-server --prefix none --format '{p}' |
  sed -E 's/ \(.*//; s/ v/ /' | sort -u)
# Reads also what the build had no use for, and so may have to download it.
crates=$(cargo metadata --locked --format-version 1 --filter-platform "$target" |
  jq -r '.packages[] | select(.source) | [.name, .version, .license // "see below", (.manifest_path | rtrimstr("/Cargo.toml")), (.authors | join(", "))] | @tsv')

echo "The crates in the ferrumbase binary, each with its licence and what it says of it. Of several licences any one will do.
Rust's own library is in it too: MIT OR Apache-2.0, https://github.com/rust-lang/rust."
declare -A said
while IFS=$'\t' read -r name version licence directory authors; do
  grep -qxF "$name $version" <<<"$linked" || continue
  printf '\n%s\n%s %s: %s\n' "$(printf '=%.0s' {1..80})" "$name" "$version" "$licence"
  found=
  while IFS= read -r file; do
    found=1
    sum=$(sha256sum <"$file")
    if [ -n "${said[$sum]:-}" ]; then
      echo "(${file#"$directory"/} is the same as that of ${said[$sum]})"
    else
      said[$sum]="$name $version"
      printf '\n%s\n\n' "--- ${file#"$directory"/}"
      cat "$file"
    fi
  done < <(find "$directory" -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'copyright*' \) | sort)
  [ -n "$found" ] || echo "(it comes without a text; by ${authors:-nobody it names})"
done <<<"$crates"
