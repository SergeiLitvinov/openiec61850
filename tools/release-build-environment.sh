#!/usr/bin/env bash
# Stable inventory for the Linux release build and independent rebuild.
set -euo pipefail
export LC_ALL=C

rustc -vV
cargo -V
compiler=$(cc -dumpfullversion)
printf 'C compiler version: %s\n' "$compiler"
ld --version | sed -n '1p'
tar --version | sed -n '1p'
gzip --version | sed -n '1p'
pcap=$(pcap-config --version)
printf 'libpcap version: %s\n' "$pcap"
dpkg-query -W -f='${Package}\t${Version}\n' \
  binutils cmake gcc libc6 libc6-dev libpcap-dev ninja-build pkg-config | sort
