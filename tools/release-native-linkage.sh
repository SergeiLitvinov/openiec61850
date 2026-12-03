#!/usr/bin/env bash
# Native dependency inventory for a locally built Linux release library.
set -euo pipefail
export LC_ALL=C

library=${1:?expected a locally built shared library}
resolved=$(LC_ALL=C ldd "$library")
if grep -Fq '=> not found' <<<"$resolved"; then
  printf '%s\n' "$resolved" >&2
  exit 1
fi
{
  printf '%s\n' '[ELF DT_NEEDED]'
  LC_ALL=C readelf --dynamic "$library" |
    sed -n 's/.*(NEEDED).*\[\([^]]*\)\].*/\1/p' | LC_ALL=C sort -u
  printf '\n%s\n' '[Resolved on the build runner]'
  printf '%s\n' "$resolved" |
    sed -E 's/^[[:space:]]+//; s/[[:space:]]+\(0x[[:xdigit:]]+\)$//' | LC_ALL=C sort
  printf '\n%s\n' '[Runtime file, Debian package, version]'
  printf '%s\n' "$resolved" |
    awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' |
    LC_ALL=C sort -u |
    while IFS= read -r path; do
      canonical=$(realpath -- "$path")
      owners=$(dpkg-query -S -- "$canonical" 2>/dev/null || true)
      packages=$(printf '%s\n' "$owners" |
        sed -n 's/^\([a-z0-9][a-z0-9+.-]*\(:[a-z0-9-]*\)\?\): \/.*/\1/p' |
        LC_ALL=C sort -u)
      if [[ -z "$packages" ]]; then
        printf '%s\t%s\n' "$path" 'package owner unresolved'
        continue
      fi
      while IFS= read -r package; do
        version=$(dpkg-query -W -f='${Version}' -- "$package")
        printf '%s\t%s\t%s\n' "$path" "$package" "$version"
      done <<< "$packages"
    done
}
