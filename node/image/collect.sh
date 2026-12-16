#!/bin/sh
# Copies programs and the shared libraries they load into a tree:
# collect.sh <tree> <program or library>...
set -eu
tree=$1
shift
mkdir -p "$tree/usr/bin" "$tree/usr/lib"
for f in "$@"; do
	case $f in
	*.so*) cp -L "$f" "$tree/usr/lib/" ;;
	*) cp -L "$f" "$tree/usr/bin/" ;;
	esac
	ldd "$f" | awk '$2 == "=>" && $3 ~ /^\/(usr\/)?lib\/lib/ && $3 !~ /libc\.musl/ {print $3}' |
		while read -r lib; do cp -L "$lib" "$tree/usr/lib/"; done
done
cp -L /lib/ld-musl-x86_64.so.1 "$tree/usr/lib/"
