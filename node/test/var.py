#!/usr/bin/env python3
"""Checks that a node encrypts /var, and starts with no other /var than its own.

    var.py <image dir> <key dir> <crucible>

Runs in the tools container (`make node-test`). One machine boots for the
first time, and again. Every attack then starts from a copy of it. Another has
a recovery key, and its /var is read with that alone.
"""

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from vm import PANIC, VM, Site, firmware_variables, machine_id, make_disk

MIB = 1 << 20
VAR = (1 + 256 + 2 * (1024 + 16)) * MIB  # where disk.sh puts it, after both slots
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


class Recovery:
    """A site's recovery key, and a machine whose config has the public half."""

    def __init__(self, crucible, work, image, keys):
        self.crucible, self.private = crucible, work / "recovery.key"
        public = self.run("keygen", "--private-key-out", self.private).stdout.strip()
        self.machine = Machine(work)
        self.id = machine_id(work / "tpm")
        config = work / "config"
        config.write_text(Site(work / "site").sign(self.id, 1, {
            "hostname": "worker1", "network": {"interfaces": []}, "recoveryKey": public,
            "kubeadm": {"action": "Join", "config": ""}}))
        self.config = config.read_bytes()
        make_disk(image, "kernel.signed.efi", self.machine.disk, VAR_SIZE // MIB, config)
        firmware_variables(keys, self.machine.variables)

    def run(self, *args):
        return subprocess.run([self.crucible, "recovery", *args], capture_output=True, text=True)

    def boot(self, said, unsaid=None):
        def check(vm):
            vm.wait(r"crucible-agent: worker1 is configured")
            assert said in vm.output(), f"it never said {said!r}"
            assert not unsaid or unsaid not in vm.output(), f"it said {unsaid!r}"
            vm.ctrl_alt_delete()
            vm.wait_down()
        self.machine.boot(check)

    def open(self, private):
        """What `crucible recovery open` makes of the disk: the result, and the
        disk's key."""
        with tempfile.TemporaryDirectory() as tmp, open(self.machine.disk, "rb") as disk:
            partition, key = Path(tmp) / "partition", Path(tmp) / "key"
            disk.seek(VAR)
            partition.write_bytes(disk.read(HEADER))
            result = self.run("open", "--partition", partition, "--private-key", private, "--disk-key-out", key)
            return result, key.read_bytes() if key.exists() else None

    def made(self):
        self.boot("crucible-agent: the site's recovery key can open /var")

    def kept(self):
        self.boot("crucible-var: opened /var", "recovery re")

    def repaired(self):
        self.machine.write(VAR + 4096, b"\xff" * 4096)
        self.boot("crucible-agent: repaired the disk's recovery record")

    def opens_without_the_tpm(self):
        shutil.rmtree(self.machine.work / "tpm")
        result, key = self.open(self.private)
        assert result.returncode == 0 and self.id in result.stdout, result.stderr
        with tempfile.TemporaryDirectory() as tmp, open(self.machine.disk, "rb") as disk:
            image = Path(tmp) / "image"
            disk.seek(VAR + HEADER)
            with open(image, "wb") as f:
                for sector in range((VAR_SIZE - HEADER) // 512):
                    cipher = Cipher(algorithms.AES(key), modes.XTS(sector.to_bytes(16, "little"))).decryptor()
                    f.write(cipher.update(disk.read(512)))
            found = subprocess.run(["debugfs", "-R", "cat /lib/crucible/machine.json", image], capture_output=True)
            assert found.stdout == self.config, f"the machine config isn't there: {found.stderr}"

    def another_key(self):
        other = self.private.with_name("other.key")
        self.run("keygen", "--private-key-out", other)
        result, key = self.open(other)
        assert result.returncode != 0 and key is None, "another recovery key opened it"
        assert "another recovery key" in result.stderr, result.stderr


def main():
    image, keys, crucible = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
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

        work = Path(tmp) / "recovery"
        work.mkdir()
        recovery = Recovery(crucible, work, image, keys)
        case("the disk gets a recovery record", recovery.made)
        case("which stays as it is", recovery.kept)
        case("and is repaired", recovery.repaired)
        case("another recovery key doesn't open it", recovery.another_key)
        case("the recovery key opens /var without the TPM", recovery.opens_without_the_tpm)
    sys.exit(failed)


if __name__ == "__main__":
    main()
