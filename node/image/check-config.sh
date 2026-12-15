#!/bin/sh
# Fails when kconfig silently dropped something the fragment asks for, which
# it does when a dependency is missing or an option has been renamed.
set -eu
fragment=$1 config=$2 bad=0
while IFS= read -r line; do
	case $line in
	CONFIG_*=n) name=${line%=n}; grep -q "^$name=" "$config" || continue ;;
	CONFIG_*) grep -qxF "$line" "$config" && continue ;;
	"# CONFIG_"*" is not set") name=${line#\# }; name=${name% is not set}; grep -q "^$name=" "$config" || continue ;;
	*) continue ;;
	esac
	echo "not applied: $line" >&2
	bad=1
done <"$fragment"
exit $bad
