#!/usr/bin/env python3
"""Installs a blank VM over the network and boots it.

    install.py <image dir> <key dir>

Runs in the tools container (`make node-test-install`). `crucible netboot`
answers beside a DHCP server that stands for the site's own. Secure Boot is
on, and the firmware is never told where anything is.
"""

import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from vm import PANIC, VM, firmware_variables

MIB = 1 << 20
MAC = "52:54:00:09:00:01"
SITE, BOOT, NODE = "10.9.0.1", "10.9.0.2", "10.9.0.50"
SECRET = "abcdef.thisisnotarealtoken"
INSTALLED = r"crucible-installer: installed"
REFUSED = r"crucible-installer: not installed: .*"
CONFIGURED = r"crucible-agent: blank1 is configured"


def sh(*command):
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)


def site_dhcp():
    """Gives out one address, and knows nothing about booting."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for option in (socket.SO_REUSEADDR, socket.SO_BROADCAST):
        s.setsockopt(socket.SOL_SOCKET, option, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"br0")
    s.bind(("", 67))
    while True:
        p = s.recv(2048)
        kind = p[p.index(b"\x63\x82\x53\x63") + 6]
        if p[0] != 1 or kind not in (1, 3):
            continue
        header = struct.pack("!BBBB4sHH4s4s4s4s", 2, 1, 6, 0, p[4:8], 0, 0x8000, bytes(4), socket.inet_aton(NODE),
                             bytes(4), bytes(4)) + p[28:44] + bytes(192) + b"\x63\x82\x53\x63"
        options = bytes([53, 1, 2 if kind == 1 else 5, 54, 4]) + socket.inet_aton(SITE) + bytes([51, 4]) \
            + struct.pack("!I", 3600) + bytes([1, 4, 255, 255, 255, 0, 3, 4]) + socket.inet_aton(SITE) + b"\xff"
        s.sendto((header + options).ljust(300, b"\0"), ("255.255.255.255", 68))


class BootServer:
    def __init__(self, program, images, machines):
        self.process = subprocess.Popen([program, "netboot", "--interface", "br0", "--address", f"{BOOT}:80",
                                         "--images", images, "--machines", machines])

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.terminate()
        assert self.process.wait(10) == 0, "the boot server failed"


class Machine:
    """A machine with a disk to install on, another with someone's data, and
    its own firmware variables and TPM."""

    def __init__(self, work, keys):
        self.work, self.variables = work, work / "vars"
        self.disk, self.data = work / "disk", work / "data"
        for disk, size in ((self.disk, 2048), (self.data, 3072)):
            with open(disk, "wb") as f:
                f.truncate(size * MIB)
        with open(self.data, "r+b") as f:
            f.write(b"bluestore block device\n")
        firmware_variables(keys, self.variables)

    def boot(self, network):
        # A one-time network boot, as a BMC asks for.
        first = ",bootindex=1" if network else ""
        return VM(self.work, self.disk, self.variables, memory=2048, nic=[
            "-netdev", "tap,id=n,ifname=t0,script=no,downscript=no",
            "-device", f"virtio-net-pci,netdev=n,mac={MAC}{first}",
            "-object", "rng-random,id=r,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=r",
            "-drive", f"if=none,id=data,format=raw,file={self.data}",
            "-device", "virtio-blk-pci,drive=data,serial=DATA",
        ])

    def run(self, network, check):
        vm = self.boot(network)
        start = time.monotonic()
        try:
            check(vm)
            print(f"PASS {check.__name__} ({time.monotonic() - start:.0f}s)", flush=True)
        except Exception:
            print(f"FAIL {check.__name__}\n--- console ---\n{vm.output()[-12000:]}", flush=True)
            raise
        finally:
            vm.stop()


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def holds(path, text):
    """Whether a disk has some text on it anywhere."""
    return subprocess.run(["grep", "-qaF", text, path], check=False).returncode == 0


def installs(vm):
    seen = vm.wait(INSTALLED, REFUSED, PANIC, timeout=900)
    assert seen == INSTALLED, re.findall(REFUSED, vm.output())
    vm.wait(r"crucible-init: rebooting into the node")
    vm.process.wait(60)


def refuses(vm):
    assert vm.wait(INSTALLED, REFUSED, timeout=900) == REFUSED, "it installed"


def starts(vm):
    assert vm.wait(CONFIGURED, PANIC) == CONFIGURED, "it panicked"
    # From the installer's boot entry, not the firmware's fallback path.
    assert re.search(r'BdsDxe: starting Boot\d+ "crucible"', vm.output()), "not from the crucible boot entry"
    vm.ctrl_alt_delete()
    vm.wait_down()


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    sh("ip", "link", "add", "br0", "type", "bridge")
    sh("ip", "addr", "add", f"{SITE}/24", "dev", "br0")
    sh("ip", "addr", "add", f"{BOOT}/24", "dev", "br0")
    sh("ip", "link", "set", "br0", "up")
    sh("ip", "tuntap", "add", "t0", "mode", "tap")
    sh("ip", "link", "set", "t0", "master", "br0", "up")
    threading.Thread(target=site_dhcp, daemon=True).start()

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        machines = work / "machines"
        files = machines / MAC
        files.mkdir(parents=True)
        (files / "disk.json").write_text("{}")
        (files / "machine.json").write_text(json.dumps({
            "hostname": "blank1",
            "network": {"interfaces": [{"name": "node0", "mac": MAC, "addresses": [f"{NODE}/24"]}]},
            "kubeadm": {"action": "Join", "config": f"# {SECRET}"},
        }))
        machine = Machine(work, keys)
        data = digest(machine.data)

        # A server that changes one byte of the root, for a blank machine and
        # for one that has a node.
        bad = work / "bad"
        bad.mkdir()
        for name in ("installer.signed.efi", "kernel.signed.efi", "root.erofs"):
            shutil.copy(image / name, bad / name)
        with open(bad / "root.erofs", "r+b") as f:
            f.seek(os.path.getsize(bad / "root.erofs") // 2)
            byte = f.read(1)[0]
            f.seek(-1, os.SEEK_CUR)
            f.write(bytes([byte ^ 1]))

        blank = digest(machine.disk)
        with BootServer(image / "crucible", bad, machines):
            machine.run(True, refuses)
        assert digest(machine.disk) == blank, "a root that was refused changed the disk"

        with BootServer(image / "crucible", image, machines):
            machine.run(True, installs)
            # Other programs than the installer's own have to agree.
            problems = subprocess.run(["sgdisk", "--verify", machine.disk], check=True, capture_output=True, text=True)
            assert "No problems found" in problems.stdout, problems.stdout
            sh("dd", f"if={machine.disk}", f"of={work}/esp", "bs=1M", "skip=1", "count=256", "status=none")
            sh("fsck.vfat", "-n", work / "esp")
            assert holds(machine.disk, SECRET), "the machine config isn't there for the node"
            machine.run(False, starts)
            assert not holds(machine.disk, SECRET), "the machine config is still readable on the disk"

            # Without one to serve, it can only come from /var.
            (files / "machine.json").unlink()
            machine.run(True, installs)
            machine.run(False, starts)

        before = digest(machine.disk)
        with BootServer(image / "crucible", bad, machines):
            machine.run(True, refuses)
        assert digest(machine.disk) == before, "a server with a bad root changed an installed node"
        machine.run(False, starts)
        assert digest(machine.data) == data, "a disk with data on it was changed"
    print("PASS a blank machine installs, starts and reinstalls, and a bad server changes nothing", flush=True)


if __name__ == "__main__":
    main()
