#!/usr/bin/env python3
"""Hangs a node's disk, and checks that the watchdog resets it.

    watchdog.py <image dir> <key dir>

Runs in the tools container (`make node-test`). The VM has the watchdog of an
Intel chipset, which QEMU emulates.
"""

import sys
import tempfile
import time
from pathlib import Path

from vm import KVM, PANIC, VM, firmware_variables, make_disk

# Without a machine config, this is as far as a node gets.
UP = r"crucible-agent: no machine config"
TIMEOUT = 60  # the watchdog's, in crates/init
DISK_LIMIT = 120


def boot(work, disk, variables):
    vm = VM(work, disk, variables)
    try:
        assert vm.wait(UP, PANIC) == UP, "it panicked"
        assert "the watchdog resets a hang" in vm.output(), "it has no watchdog"
    except AssertionError as e:
        vm.stop()
        raise AssertionError(f"{e}\n{vm.output()[-12000:]}") from e
    return vm


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        disk, variables = work / "disk", work / "vars"
        make_disk(image, "kernel.signed.efi", disk)
        firmware_variables(keys, variables)
        vm = None
        start = time.monotonic()
        try:
            vm = boot(work, disk, variables)
            time.sleep(TIMEOUT * 2)
            assert vm.process.poll() is None, "it was reset, with nothing wrong"
            print(f"PASS a node that works is left alone ({time.monotonic() - start:.0f}s)", flush=True)

            # A byte a second. One request gets through before the limit bites.
            vm.command("block_set_io_throttle", device="disk", bps=1, bps_rd=0, bps_wr=0, iops=0, iops_rd=0, iops_wr=0)
            vm.wait(r"letting the watchdog reset the node: the disk doesn't answer", PANIC,
                    timeout=DISK_LIMIT * (3 if KVM else 6))
            # QEMU exits instead of resetting.
            vm.process.wait(TIMEOUT * (4 if KVM else 8))
            assert "Kernel panic" not in vm.output(), "it panicked instead"
            events = vm.replies.read()
            assert '"WATCHDOG"' in events, f"something else reset it: {events}"
            print(f"PASS one whose disk hangs is reset ({time.monotonic() - start:.0f}s)", flush=True)
            vm.stop()

            vm = boot(work, disk, variables)
            print(f"PASS and starts again ({time.monotonic() - start:.0f}s)", flush=True)
        except Exception as e:
            print(f"FAIL: {e}\n--- console ---\n{vm.output()[-12000:] if vm else ''}", flush=True)
            sys.exit(1)
        finally:
            if vm:
                vm.stop()


if __name__ == "__main__":
    main()
