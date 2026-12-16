#!/usr/bin/env python3
"""Checks that root on a node can't kexec its way past Secure Boot.

    kexec.py <image dir> <key dir>

Runs in the tools container (`make node-test`). It boots a kernel configured
like a node's, whose PID 1 is crates/kexec-test, and gives it a disk of
kernels to try: a signed one, and ones a node must refuse. It also hands the
signed one an initramfs of its own, which nobody signed.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

from vm import PANIC, VM, firmware_variables, make_disk

KERNEL = "kexec-test.efi"
SLOT = 64 << 20  # as in crates/kexec-test


def sign(kernel, key, cert, signed):
    subprocess.run(["sbsign", "--key", key, "--cert", cert, "--output", signed, kernel], check=True,
                   capture_output=True)


def cpio(name, data):
    """A newc archive of one file."""
    def entry(name, mode, data):
        fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0]
        head = b"070701" + b"".join(b"%08X" % f for f in fields) + name.encode() + b"\0"
        return head + b"\0" * (-len(head) % 4) + data + b"\0" * (-len(data) % 4)
    return entry(name, 0o100644, data) + entry("TRAILER!!!", 0, b"")


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        unsigned = image / KERNEL
        signed, stranger = work / "signed.efi", work / "stranger.efi"
        sign(unsigned, keys / "db.key", keys / "db.crt", signed)
        # Signed properly, with a key the firmware doesn't know.
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
                        "-subj", "/CN=a stranger", "-keyout", work / "key", "-out", work / "crt"],
                       check=True, capture_output=True)
        sign(unsigned, work / "key", work / "crt", stranger)
        altered = bytearray(signed.read_bytes())
        altered[len(unsigned.read_bytes()) // 2] ^= 0xFF

        files = [signed.read_bytes(), unsigned.read_bytes(), bytes(altered), stranger.read_bytes(),
                 cpio("injected", b"unsigned\n")]
        with open(work / "kernels", "wb") as f:
            f.truncate(SLOT * (len(files) + 1))
            f.seek(8)
            for data in files:
                assert len(data) <= SLOT, "a kernel doesn't fit its slot"
                f.write(len(data).to_bytes(8, "little"))
            for i, data in enumerate(files, 1):
                f.seek(SLOT * i)
                f.write(data)

        disk, variables = work / "disk", work / "vars"
        make_disk(image, signed, disk)
        firmware_variables(keys, variables)
        vm = VM(work, disk, variables, memory=2048, nic=[
            "-drive", f"if=none,id=kernels,format=raw,file={work / 'kernels'}",
            "-device", "virtio-blk-pci,drive=kernels,serial=kexec-test"])
        try:
            passed = r"kexec-test: PASSED"
            assert vm.wait(passed, r"kexec-test: FAILED.*", PANIC) == passed, "see the console"
            assert vm.output().count("Linux version") == 2, "it passed without starting a second kernel"
            print("PASS a node only kexecs into kernels we signed, and ignores their initramfs", flush=True)
        except AssertionError as e:
            print(f"FAIL kexec: {e}\n--- console ---\n{vm.output()[-12000:]}", flush=True)
            sys.exit(1)
        finally:
            vm.stop()


if __name__ == "__main__":
    main()
