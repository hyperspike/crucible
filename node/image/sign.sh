#!/bin/sh
# Signs the node's and the installer's kernel for Secure Boot: sign.sh <image dir> <key dir>.
#
# The key directory holds db.key and db.crt. If it's empty, a throwaway
# development key is made. Release keys never belong in this repository.
set -eu
image=$1 keys=$2
if [ ! -e "$keys/db.key" ] && [ ! -e "$keys/db.crt" ]; then
	mkdir -p "$keys"
	(umask 077 && openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
		-subj "/CN=crucible development, not for production" \
		-keyout "$keys/db.key" -out "$keys/db.crt" 2>/dev/null)
	echo "made a development signing key in $keys" >&2
fi
for kernel in kernel installer; do
	sbsign --key "$keys/db.key" --cert "$keys/db.crt" --output "$image/$kernel.signed.efi" "$image/$kernel.efi"
	sbverify --cert "$keys/db.crt" "$image/$kernel.signed.efi"
done
