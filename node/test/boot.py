#!/usr/bin/env python3
"""Boots a node image in a UEFI VM, and checks that it only boots intact.

    boot.py <image dir> <key dir>

Runs in the tools container (`make node-test`). Secure Boot is on in every
case, with only crucible's key enrolled.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIRMWARE = Path("/usr/share/OVMF")
OWNER = "2f4d9c1e-6a53-4b0f-9b57-6f0f3a6d8c21"  # an arbitrary owner GUID for our key
KVM = os.access("/dev/kvm", os.R_OK | os.W_OK)
TIMEOUT = 120 if KVM else 600
UP = r"crucible-agent: node is up"
PANIC = r"Kernel panic - not syncing"


class VM:
    """A VM with its serial console in a file."""

    def __init__(self, work, disk, variables):
        self.console = work / "console"
        self.console.write_bytes(b"")
        qmp = work / "qmp"
        self.process = subprocess.Popen([
            "qemu-system-x86_64", "-nodefaults", "-display", "none", "-no-reboot",
            "-machine", "q35,smm=on", "-accel", "kvm" if KVM else "tcg",
            "-cpu", "host" if KVM else "max", "-smp", "2", "-m", "1024",
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.secboot.fd",
            "-drive", f"if=pflash,format=raw,unit=1,file={variables}",
            "-drive", f"if=none,id=disk,format=raw,file={disk}",
            "-device", "virtio-blk-pci,drive=disk",
            "-serial", f"file:{self.console}", "-qmp", f"unix:{qmp},server,wait=off",
        ])
        while not qmp.exists():
            assert self.process.poll() is None, "QEMU didn't start"
            time.sleep(0.05)
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.connect(str(qmp))
        self.replies = self.socket.makefile()
        self.replies.readline()
        self.command("qmp_capabilities")

    def command(self, name, **arguments):
        self.socket.sendall(json.dumps({"execute": name, "arguments": arguments}).encode() + b"\n")
        while True:
            reply = json.loads(self.replies.readline())
            if "event" not in reply:
                assert "error" not in reply, reply
                return

    def output(self):
        return self.console.read_text(errors="replace")

    def wait(self, *patterns):
        """Waits for one of the patterns, and returns the one it saw."""
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            # Once QEMU has exited, what it wrote last still has to be read.
            exited = self.process.poll() is not None
            for pattern in patterns:
                if re.search(pattern, self.output()):
                    return pattern
            if exited:
                break
            time.sleep(0.2)
        raise AssertionError(f"never saw {' or '.join(patterns)}")

    def stop(self):
        self.process.kill()
        self.process.wait()


def intact(vm, disk):
    assert vm.wait(UP, PANIC) == UP, "it panicked"
    output = vm.output()
    partitions = int(re.search(r"(\d+) disks by partition", output)[1])
    assert partitions == 4, f"udev named {partitions} partitions, not 4"
    assert not re.search(r"crucible-init: .*(exited|can't|kill)", output), "a service failed"
    keys = [{"type": "qcode", "data": k} for k in ("ctrl", "alt", "delete")]
    vm.command("send-key", keys=keys)
    vm.wait(r"crucible-init: going down")
    assert vm.process.wait(TIMEOUT) == 0, "QEMU failed"
    assert "/var unmounted" in vm.output(), "/var wasn't unmounted"


def unsigned(vm, disk):
    vm.wait(r"Access Denied|Security Violation")
    time.sleep(10 if KVM else 30)
    assert "Linux version" not in vm.output(), "the firmware ran an unsigned kernel"


def tampered(vm, disk):
    assert vm.wait(UP, PANIC) == PANIC, "it booted from a tampered root"
    assert "starting services" not in vm.output(), "it ran services from a tampered root"
    assert re.search(r"verity.*corrupt", vm.output()), "it panicked, but not over verity"


def tamper(disk):
    """Changes a byte of the root that EROFS itself never looks at: the
    1024 bytes before its superblock. Only dm-verity can notice."""
    with open(disk, "r+b") as f:
        f.seek((1 + 256) * 1024 * 1024 + 100)
        f.write(b"\xff")


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    failed = False
    cases = [
        (intact, "kernel.signed.efi", None),
        (unsigned, "kernel.efi", None),
        (tampered, "kernel.signed.efi", tamper),
    ]
    for check, kernel, change in cases:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            disk, variables = work / "disk", work / "vars"
            subprocess.run(["sh", HERE.parent / "image/disk.sh", image, image / kernel, disk], check=True)
            if change:
                change(disk)
            shutil.copy(FIRMWARE / "OVMF_VARS_4M.fd", variables)
            cert = str(keys / "db.crt")
            subprocess.run(["virt-fw-vars", "--loglevel", "ERROR", "--inplace", variables,
                            "--set-pk", OWNER, cert, "--add-kek", OWNER, cert,
                            "--add-db", OWNER, cert, "--sb"], check=True)
            start = time.monotonic()
            vm = VM(work, disk, variables)
            try:
                check(vm, disk)
                print(f"PASS {check.__name__} ({time.monotonic() - start:.0f}s)", flush=True)
            except AssertionError as e:
                failed = True
                print(f"FAIL {check.__name__}: {e}\n--- console ---\n{vm.output()[-12000:]}", flush=True)
            finally:
                vm.stop()
    sys.exit(failed)


if __name__ == "__main__":
    main()
