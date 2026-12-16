package attest

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// KernelDigest returns the Authenticode digest of a signed EFI kernel, which
// is what the firmware measures when it loads it: the whole file but its
// checksum, the entry that says where its signatures are, and the signatures.
func KernelDigest(file []byte) ([sha256.Size]byte, error) {
	bad := errors.New("it isn't a signed EFI program")
	word := func(at int) int {
		if at < 0 || at+4 > len(file) {
			return -1
		}
		return int(binary.LittleEndian.Uint32(file[at:]))
	}
	const pe32Plus = 0x20b
	pe := word(0x3c)
	if pe < 0 || pe+24+152 > len(file) || string(file[:2]) != "MZ" || string(file[pe:pe+4]) != "PE\x00\x00" ||
		binary.LittleEndian.Uint16(file[pe+24:]) != pe32Plus {
		return [sha256.Size]byte{}, bad
	}
	checksum, entry := pe+24+64, pe+24+144
	signatures, size := word(entry), word(entry+4)
	if size <= 0 || signatures < entry+8 || signatures+size != len(file) {
		return [sha256.Size]byte{}, bad
	}
	h := sha256.New()
	h.Write(file[:checksum])
	h.Write(file[checksum+4 : entry])
	h.Write(file[entry+8 : signatures])
	return [sha256.Size]byte(h.Sum(nil)), nil
}
