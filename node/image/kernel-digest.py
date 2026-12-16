#!/usr/bin/env python3
"""Prints what a signature of an unsigned EFI kernel will cover: its
Authenticode digest. crates/installer/src/kernel.rs computes the same from the
signed one."""

import hashlib
import struct
import sys

data = open(sys.argv[1], "rb").read()
# Signing pads the file to eight bytes.
data += b"\0" * (-len(data) % 8)
optional = struct.unpack_from("<I", data, 0x3C)[0] + 24
assert data[optional - 24:optional - 20] == b"PE\0\0" and data[optional:optional + 2] == b"\x0b\x02", "not PE32+"
checksum, signatures = optional + 64, optional + 144
assert data[signatures:signatures + 8] == bytes(8), "it's already signed"
print(hashlib.sha256(data[:checksum] + data[checksum + 4:signatures] + data[signatures + 8:]).hexdigest())
