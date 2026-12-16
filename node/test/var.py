#!/usr/bin/env python3
"""Checks that a node encrypts /var, and starts with no other /var than its own.

    var.py <image dir> <key dir>

Runs in the tools container (`make node-test`). One machine boots for the
first time, and again. Every attack then starts from a copy of it.
"""

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from vm import PANIC, VM, Site, firmware_variables, machine_id, make_disk

MIB = 1 << 20
VAR = (1 + 256 + 1024 + 16) * MIB  # where disk.sh puts it
VAR_SIZE = 512 * MIB
HEADER = 16 * MIB  # as in crates/var
# Not a hostname a node can have, so the agent stops there, and says so.
HOSTNAME = "not_a_hostname"
READ = r"crucible-agent: /var/lib/crucible/machine.json isn't valid"


class Machine:
    def __init__(self, work):
        self.work, self.disk, self.variables = work, work / "disk", work / "vars"

    def copy(self, work):
        for name in ("disk", "vars"):
            subprocess.run(["cp", "--sparse=always", self.work / name, work / name], check=True)
        shutil.copytree(self.work / "tpm", work / "tpm")
        return Machine(work)

    def boot(self, check, tpm="tpm"):
        (self.work / "qmp").unlink(missing_ok=True)
        vm = VM(self.work, self.disk, self.variables, tpm=tpm)
        try:
            check(vm)
        except AssertionError as e:
            raise AssertionError(f"{e}\n--- console ---\n{vm.output()[-12000:]}") from e
        finally:
            vm.stop()

    def write(self, offset, data):
        with open(self.disk, "r+b") as f:
            f.seek(offset)
            f.write(data)

    def put_var(self, offset, size):
        """Puts a filesystem an attacker made where /var's is."""
        with tempfile.TemporaryDirectory() as tmp:
            files, image = Path(tmp) / "files", Path(tmp) / "image"
            (files / "lib/crucible").mkdir(parents=True)
            (files / "lib/crucible/machine.json").write_text("planted")
            with open(image, "wb") as f:
                f.truncate(size)
            subprocess.run(["mkfs.ext4", "-q", "-d", files, image], check=True)
            self.write(offset, image.read_bytes())


def starts(*said):
    def check(vm):
        assert vm.wait(READ, PANIC) == READ, "it panicked"
        for text in said:
            assert text in vm.output(), f"it never said {text!r}"
        vm.ctrl_alt_delete()
        vm.wait_down()
    return check


def refuses(why):
    def check(vm):
        vm.wait(PANIC)
        assert why in vm.output(), f"it panicked, but never said {why!r}"
        assert "starting services" not in vm.output(), "it started services"
    return check


def contains(path, text):
    """Whether a disk has the text anywhere, at any alignment."""
    text, tail = text.encode(), b""
    with open(path, "rb") as f:
        while chunk := f.read(16 * MIB):
            if text in tail + chunk:
                return True
            tail = chunk[-len(text):]
    return False


def unencrypted(m, keys):
    """The whole partition is a plain filesystem."""
    m.put_var(VAR, VAR_SIZE)
    m.boot(refuses("something a node didn't put there"))


def swapped(m, keys):
    """The mark is there, and a plain filesystem where the encrypted one was.
    It's what editing a LUKS2 header to say "not encrypted" would come to."""
    m.put_var(VAR + HEADER, VAR_SIZE - HEADER)
    m.boot(refuses("crucible-init: stage 2: mount /var"))


def emptied(m, keys):
    """An empty disk, with a machine config of the attacker's beside it."""
    m.write(VAR, bytes(VAR_SIZE))
    m.boot(refuses("this machine's TPM has a key for another"))


def stolen(m, keys):
    """The disk, in another machine."""
    shutil.rmtree(m.work / "tpm")
    m.boot(refuses("this machine's TPM has no key for it"))


def other_firmware_keys(m, keys):
    """The firmware trusts another key too, so PCR 7 differs."""
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                    "/CN=a stranger", "-keyout", m.work / "key", "-out", m.work / "crt"], check=True,
                   capture_output=True)
    firmware_variables(keys, m.variables, m.work / "crt")
    m.boot(refuses("other Secure Boot settings"))


def no_tpm(m, keys):
    m.boot(refuses("no TPM 2.0"), tpm=None)


def interrupted(m, keys):
    """The power went before the mark was written: not an attack."""
    m.write(VAR, bytes(512))
    m.boot(starts("crucible-var: finished making /var"))


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    failed = False

    def case(name, check):
        nonlocal failed
        start = time.monotonic()
        try:
            check()
            print(f"PASS {name} ({time.monotonic() - start:.0f}s)", flush=True)
        except AssertionError as e:
            failed = True
            print(f"FAIL {name}: {e}", flush=True)

    with tempfile.TemporaryDirectory() as tmp:
        machine = Machine(Path(tmp) / "machine")
        machine.work.mkdir()
        config = machine.work / "config"
        payload = {"hostname": HOSTNAME, "network": {"interfaces": []}, "kubeadm": {"action": "Join", "config": ""}}
        config.write_text(Site(machine.work / "site").sign(machine_id(machine.work / "tpm"), 1, payload))
        # What's on the disk is the signed envelope, in base64.
        signature = json.loads(config.read_text())["signatures"][0]["sig"]
        make_disk(image, "kernel.signed.efi", machine.disk, VAR_SIZE // MIB, config)
        firmware_variables(keys, machine.variables)
        assert contains(machine.disk, signature), "the test can't find what it looks for"

        case("first boot", lambda: machine.boot(starts("crucible-var: made /var")))
        if failed:
            sys.exit(1)

        def encrypted():
            assert not contains(machine.disk, signature), "the machine config can be read from the disk"
        case("nothing on the disk is readable", encrypted)
        case("second boot", lambda: machine.boot(starts("crucible-var: opened /var")))
        for attack in (unencrypted, swapped, emptied, stolen, other_firmware_keys, no_tpm, interrupted):
            with tempfile.TemporaryDirectory(dir=tmp) as work:
                copy = machine.copy(Path(work))
                case(attack.__name__, lambda: attack(copy, keys))
    sys.exit(failed)


if __name__ == "__main__":
    main()
