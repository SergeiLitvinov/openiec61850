#!/usr/bin/env bash
# Write a reproducible native SDK archive to stdout.
set -euo pipefail
export LC_ALL=C
unset TAR_OPTIONS GZIP

parent=$1
bundle=$2
epoch=$3
if [[ ! "$bundle" =~ ^open-libiec61850-[A-Za-z0-9.+_-]+-linux-gnu$ || ! "$epoch" =~ ^[0-9]+$ ]]; then
  echo 'Invalid SDK bundle name or source epoch.' >&2
  exit 1
fi

tar --format=gnu --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
  -C "$parent" -cf - -- "$bundle" | gzip -n -9
