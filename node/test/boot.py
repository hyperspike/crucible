#!/usr/bin/env python3
"""Boots a node image in a UEFI VM, and checks that it only boots intact.

    boot.py <image dir> <key dir>

Runs in the tools container (`make node-test`). Secure Boot is on in every
case, with only crucible's key enrolled.
"""

import re
import sys
import tempfile
import time
from pathlib import Path

from vm import KVM, PANIC, VM, firmware_variables, make_disk

# Without a machine config, this is as far as a node gets.
UP = r"crucible-agent: no machine config"


def intact(vm, disk):
    assert vm.wait(UP, PANIC) == UP, "it panicked"
    output = vm.output()
    partitions = int(re.search(r"(\d+) disks by partition", output)[1])
    assert partitions == 4, f"udev named {partitions} partitions, not 4"
    assert not re.search(r"crucible-init: .*(exited|can't|kill)", output), "a service failed"
    vm.ctrl_alt_delete()
    vm.wait_down()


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
            make_disk(image, kernel, disk)
            if change:
                change(disk)
            firmware_variables(keys, variables)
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
