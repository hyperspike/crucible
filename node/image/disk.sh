#!/bin/sh
# Makes a bootable disk of an image, as an installer would lay it out, with the
# image in slot A and slot B empty:
# disk.sh <image dir> <kernel> <disk> [<MiB of /var> [<machine config>]].
# The node encrypts and formats /var itself when it first boots, so it's left
# empty, and moves the machine config there from the EFI system partition.
# It needs no root and no loop devices.
set -eu
image=$1 kernel=$2 disk=$3 var=${4:-512} config=${5:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

uuid() { echo "$1" | sed -E 's/^(.{8})(.{4})(.{4})(.{4})(.{12})$/\1-\2-\3-\4-\5/'; }
hash=$(cat "$image/root.hash")
mib=1048576
esp=256 root=1024 verity=16
for part in "root.erofs $root" "root.verity $verity"; do
	# shellcheck disable=SC2086 # a name and a size
	set -- $part
	if [ "$(stat -c %s "$image/$1")" -gt $(($2 * mib)) ]; then
		echo "$1 doesn't fit its $2 MiB partition" >&2
		exit 1
	fi
done

rm -f "$disk"
truncate -s $(((1 + esp + 2 * (root + verity) + var + 1) * mib)) "$disk"
# The type codes are the Discoverable Partitions Specification's.
sgdisk --clear \
	-n "1:1M:+${esp}M" -t 1:ef00 -c 1:crucible-esp \
	-n "2:0:+${root}M" -t 2:4f68bce3-e8cd-4db1-96e7-fbcaf984b709 -c 2:crucible-root-a \
	-u "2:$(uuid "$(echo "$hash" | cut -c1-32)")" \
	-n "3:0:+${verity}M" -t 3:2c7357ed-ebd2-46d9-aec1-23d437ec2bf5 -c 3:crucible-verity-a \
	-u "3:$(uuid "$(echo "$hash" | cut -c33-64)")" \
	-n "4:0:+${root}M" -t 4:4f68bce3-e8cd-4db1-96e7-fbcaf984b709 -c 4:crucible-root-b \
	-n "5:0:+${verity}M" -t 5:2c7357ed-ebd2-46d9-aec1-23d437ec2bf5 -c 5:crucible-verity-b \
	-n "6:0:+${var}M" -t 6:4d21b016-b534-45c2-a9fb-5c16e091fd2d -c 6:crucible-var \
	"$disk" >/dev/null

put() { dd if="$1" of="$disk" bs=1M seek="$2" conv=notrunc,sparse status=none; }

truncate -s ${esp}M "$work/esp"
mkfs.vfat -F 32 -n CRUCIBLE "$work/esp" >/dev/null
mmd -i "$work/esp" ::/EFI ::/EFI/BOOT ::/EFI/crucible
mcopy -i "$work/esp" "$kernel" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$work/esp" "$kernel" ::/EFI/crucible/a.efi
if [ -n "$config" ]; then
	mmd -i "$work/esp" ::/crucible
	mcopy -i "$work/esp" "$config" ::/crucible/machine.json
fi
put "$work/esp" 1
put "$image/root.erofs" $((1 + esp))
put "$image/root.verity" $((1 + esp + root))
