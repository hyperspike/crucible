#!/usr/bin/env python3
"""Installs a blank VM over the network and boots it.

    install.py <image dir> <key dir>

Runs in the tools container (`make node-test-install`). `crucible netboot`
answers beside a DHCP server that stands for the site's own. Secure Boot is
on, and the firmware is never told where anything is. Then the machine has a
node, which the installer may only replace when the site orders it.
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

from attest import TOKEN, CrucibleServer
from boot import tamper
from vm import PANIC, VM, Site, certify_tpm, firmware_variables, machine_id

MIB = 1 << 20
# Where /var starts, after the other partitions and both slots
# (crates/installer/src/layout.rs).
VAR = (1 + 256 + 2 * (1024 + 16)) * MIB
MAC = "52:54:00:09:00:01"
SITE, BOOT, NODE = "10.9.0.1", "10.9.0.2", "10.9.0.50"
INSTALLED = r"crucible-installer: installed"
# Only HTTP Boot is served, and waiting for PXE takes minutes.
NO_PXE = ["-fw_cfg", "name=opt/org.tianocore/IPv4PXESupport,string=n",
          "-fw_cfg", "name=opt/org.tianocore/IPv6PXESupport,string=n"]
REFUSED = r"crucible-installer: not installed: .*"
LEFT = r"crucible-installer: left the node as it is"


def sh(*command):
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)


def site_dhcp(bridge, server, leases):
    """Gives each MAC its address, and knows nothing about booting."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for option in (socket.SO_REUSEADDR, socket.SO_BROADCAST):
        s.setsockopt(socket.SOL_SOCKET, option, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, bridge.encode())
    s.bind(("", 67))
    while True:
        p = s.recv(2048)
        kind = p[p.index(b"\x63\x82\x53\x63") + 6]
        address = leases.get(p[28:34].hex(":"))
        if p[0] != 1 or kind not in (1, 3) or not address:
            continue
        header = struct.pack("!BBBB4sHH4s4s4s4s", 2, 1, 6, 0, p[4:8], 0, 0x8000, bytes(4), socket.inet_aton(address),
                             bytes(4), bytes(4)) + p[28:44] + bytes(192) + b"\x63\x82\x53\x63"
        options = bytes([53, 1, 2 if kind == 1 else 5, 54, 4]) + socket.inet_aton(server) + bytes([51, 4]) \
            + struct.pack("!I", 3600) + bytes([1, 4, 255, 255, 255, 0, 3, 4]) + socket.inet_aton(server) + b"\xff"
        s.sendto((header + options).ljust(300, b"\0"), ("255.255.255.255", 68))


class BootServer:
    def __init__(self, program, images, machines):
        self.process = subprocess.Popen([program, "netboot", "--interface", "br0", "--address", f"{BOOT}:80",
                                         "--images", images, "--machines", machines])
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex((BOOT, 80)) == 0:
                    return
            assert self.process.poll() is None, "the boot server didn't start"
            time.sleep(0.1)
        raise AssertionError("the boot server doesn't answer")

    def __enter__(self):
        return self

    def __exit__(self, failure, *_):
        self.process.terminate()
        code = self.process.wait(10)
        assert failure or code == 0, f"the boot server ended with {code}"


class Machine:
    """A machine with a disk to install on, another with someone's data, and
    its own firmware variables and TPM."""

    def __init__(self, work, keys):
        self.work, self.variables = work, work / "vars"
        self.disk, self.data = work / "disk", work / "data"
        # Both slots and the smallest /var need 2.6 GiB.
        for disk, size in ((self.disk, 3072), (self.data, 4096)):
            with open(disk, "wb") as f:
                f.truncate(size * MIB)
        with open(self.data, "r+b") as f:
            f.write(b"bluestore block device\n")
        firmware_variables(keys, self.variables)
        self.id = machine_id(work / "tpm")

    def replace_disk(self):
        self.disk.unlink()
        with open(self.disk, "wb") as f:
            f.truncate(3072 * MIB)

    def boot(self, network):
        # The network before the disk. With a boot order from QEMU, the firmware
        # deletes the boot entries of disks that aren't in it.
        first = ",bootindex=1" if network else ""
        (self.work / "qmp").unlink(missing_ok=True)
        return VM(self.work, self.disk, self.variables, memory=2048, disk_order=2 if network else None, nic=[
            "-netdev", "tap,id=n,ifname=t0,script=no,downscript=no",
            "-device", f"virtio-net-pci,netdev=n,mac={MAC}{first}",
            "-object", "rng-random,id=r,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=r",
            *NO_PXE,
            "-smbios", "type=1,serial=S1",
            "-drive", f"if=none,id=data,format=raw,file={self.data}",
            "-device", "virtio-blk-pci,drive=data,serial=DATA",
        ])

    def run(self, name, network, check):
        vm = self.boot(network)
        start = time.monotonic()
        try:
            check(vm)
            print(f"PASS {name} ({time.monotonic() - start:.0f}s)", flush=True)
        except Exception:
            print(f"FAIL {name}\n--- console ---\n{vm.output()[-12000:]}", flush=True)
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
    seen = vm.wait(INSTALLED, REFUSED, LEFT, PANIC, timeout=900)
    assert seen == INSTALLED, re.findall(REFUSED, vm.output())
    vm.wait(r"crucible-init: rebooting into the node")
    vm.process.wait(60)


def refuses(why):
    def check(vm):
        assert vm.wait(INSTALLED, REFUSED, timeout=900) == REFUSED, "it installed"
        assert why in vm.output(), f"it never said {why!r}"
    return check


def leaves(*says):
    def check(vm):
        assert vm.wait(LEFT, INSTALLED, REFUSED, PANIC, timeout=900) == LEFT, "it didn't leave the node alone"
        for line in says:
            assert line in vm.output(), f"it never said {line!r}"
        vm.wait(r"crucible-init: rebooting into the node")
        vm.process.wait(60)
    return check


def panics(vm):
    assert vm.wait(PANIC, r"crucible-agent: \S+ is configured") == PANIC, "it started with a damaged root"


def asks_for_the_installer(vm):
    vm.wait(r"crucible-init: the last 3 boots failed, starting the installer")
    vm.process.wait(60)


def starts(hostname, *says, never=None):
    def check(vm):
        configured = rf"crucible-agent: {hostname} is configured"
        assert vm.wait(configured, r"crucible-agent: \S+ is configured", PANIC) == configured, "it isn't " + hostname
        for line in says:
            assert line in vm.output(), f"it never said {line!r}"
        assert never is None or never not in vm.output(), f"it said {never!r}"
        # From a slot's boot entry, which the installer makes, not the
        # firmware's fallback path.
        assert re.search(r'BdsDxe: starting Boot\w+ "crucible-[ab]"', vm.output()), "not from a slot's boot entry"
        vm.ctrl_alt_delete()
        vm.wait_down()
    return check


def config(hostname, server=None):
    """Names the server whose orders count, if there's one."""
    secrets = {"secrets": {"url": f"http://{BOOT}", "key": server.public()}} if server else {}
    return {
        **secrets,
        "hostname": hostname,
        "installDisk": {"minSize": 1 << 30},
        "network": {"interfaces": [{"name": "node0", "mac": MAC, "addresses": [f"{NODE}/24"]}]},
        "kubeadm": {"action": "Join", "config": "${CRUCIBLE_JOIN_TOKEN}" if server else ""},
    }


def network():
    """The site's network, with a DHCP server that knows nothing of booting."""
    sh("ip", "link", "add", "br0", "type", "bridge")
    sh("ip", "addr", "add", f"{SITE}/24", "dev", "br0")
    sh("ip", "addr", "add", f"{BOOT}/24", "dev", "br0")
    sh("ip", "link", "set", "br0", "up")
    sh("ip", "tuntap", "add", "t0", "mode", "tap")
    sh("ip", "link", "set", "t0", "master", "br0", "up")
    threading.Thread(target=site_dhcp, args=("br0", SITE, {MAC: NODE}), daemon=True).start()


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    network()

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        machines = work / "machines"
        machines.mkdir()
        machine = Machine(work, keys)
        ours, stranger = Site(work / "ours"), Site(work / "stranger")
        data = digest(machine.data)
        served = machines / f"{machine.id}.json"
        program = image / "crucible"

        bad = work / "bad"
        bad.mkdir()
        for name in ("installer.signed.efi", "kernel.signed.efi", "root.erofs"):
            shutil.copy(image / name, bad / name)
        with open(bad / "root.erofs", "r+b") as f:
            f.seek(os.path.getsize(bad / "root.erofs") // 2)
            byte = f.read(1)[0]
            f.seek(-1, os.SEEK_CUR)
            f.write(bytes([byte ^ 1]))

        served.write_text(ours.sign(machine.id, 1, config("first")))
        before = digest(machine.disk)
        with BootServer(program, bad, machines):
            machine.run("refuses an altered root", True, refuses("the root isn't the one"))
        assert digest(machine.disk) == before, "a root that was refused changed the disk"

        # It's how the site learns of a machine: its TPM proves its ID, and its
        # maker that it's a TPM.
        makers = work / "makers"
        certify_tpm(work / "tpm", makers)
        server = CrucibleServer(program, image, keys, ours, "br0", BOOT, 80, makers)
        machine.run("announces a machine that has no config", True, refuses(f"machines/{machine.id}.json"))
        said = [l for l in server.log.read_text().splitlines() if "a machine announced itself" in l]
        for fact in (machine.id, "certificate=Verified", 'issuer="CN=a TPM maker"', "serial=S1", MAC):
            assert said and fact in said[-1], f"no {fact} in {server.log.read_text()}"

        first, second = (ours.sign(machine.id, n, config(name, server)) for n, name in ((1, "first"), (2, "second")))
        signature = json.loads(first)["signatures"][0]["sig"]

        def order(server, **orders):
            (server.secrets / f"{machine.id}.json").write_text(json.dumps({"joinToken": TOKEN, **orders}))

        order(server)
        server.serve(machine.id, first)
        machine.run("installs a blank machine", True, installs)
        # Other programs than the installer's own have to agree.
        problems = subprocess.run(["sgdisk", "--verify", machine.disk], check=True, capture_output=True, text=True)
        assert "No problems found" in problems.stdout, problems.stdout
        sh("dd", f"if={machine.disk}", f"of={work}/esp", "bs=1M", "skip=1", "count=256", "status=none")
        sh("fsck.vfat", "-n", work / "esp")
        assert holds(machine.disk, signature), "the machine config isn't there for the node"
        machine.run("starts", False, starts("first"))
        assert not holds(machine.disk, signature), "the machine config is still readable on the disk"

        def left(name, hostname, *says):
            before = digest(machine.disk)
            machine.run(name, True, leaves(*says))
            assert digest(machine.disk) == before, "a node that was left alone was changed"
            # The reboot that comes next, which the VM ended at.
            machine.run("and starts it, though the network is first", True, starts(hostname))

        server.serve(machine.id, second)
        left("leaves a node alone without an order", "first", "its OS is whole")

        # The node told the TPM its site when it booted from the disk. Only a
        # boot that PCR 7 doesn't tell apart from that can read it.
        order(server, reinstall="1")
        server.serve(machine.id, stranger.sign(machine.id, 9, config("evil", server)))
        left("refuses another site's config", "first", "another site")

        server.serve(machine.id, second)
        machine.run("reinstalls by order", True, installs)
        machine.run("keeps /var and takes the newer config", False,
                    starts("second", "opened /var with the TPM's key", "took a newer machine config"))

        order(server, reinstall="1", reset="1")
        resets = ("resetting /var", "reset /var, so the node joins again")
        machine.run("reinstalls by order, to reset /var", True, installs)
        machine.run("resets /var, and is still itself", False,
                    starts("second", "opened /var with the TPM's key", *resets))
        machine.run("resets it once", False, starts("second", never="resetting /var"))

        with open(machine.disk, "r+b") as f:
            f.seek(MIB)
            f.write(bytes(512))
        machine.run("starts an install again that was cut off", False, installs)
        machine.run("and then resets /var too", False, starts("second", *resets))

        tamper(machine.disk)
        for n in (1, 2, 3):
            machine.run(f"can't start from a damaged root ({n} of 3)", False, panics)
        machine.run("asks for the installer", False, asks_for_the_installer)
        machine.run("which repairs the root", False, installs)
        machine.run("and the node is back", False, starts("second", "opened /var with the TPM's key"))

        (work / "planted").write_text(first)
        esp = f"{machine.disk}@@1M"
        sh("mcopy", "-o", "-i", esp, work / "planted", "::/crucible/machine.json")
        machine.run("starts in spite of a planted config", False,
                    starts("second", "refusing the newer machine config"))
        machine.run("and again", False, starts("second"))

        order(server, reinstall="1", reset="1", wipe="1")
        left("makes no new /var that the config doesn't allow", "second", "the machine config doesn't allow it")
        third = ours.sign(machine.id, 3, config("third", server) | {"wipe": True})
        server.serve(machine.id, third)
        machine.run("installs by order, to make a new /var", True, installs)
        makes = "made /var, encrypted with a new key in the TPM"
        machine.run("makes a new /var", False, starts("third", makes, never="resetting /var"))
        machine.run("makes it once", False, starts("third", "opened /var with the TPM's key", never=makes))

        # The disk is cleared before the TPM forgets its key. The power goes in
        # between, and when it's back there's no such order any more.
        order(server, reinstall="1", reset="1")
        with open(machine.disk, "r+b") as f:
            for start, size in ((MIB, 512), (VAR, 16 * MIB)):
                f.seek(start)
                f.write(bytes(size))
        machine.run("goes on with a wipe that was cut off", False, installs)
        machine.run("and makes a new /var", False, starts("third", makes))

        machine.replace_disk()
        order(server, reinstall="1", reset="1", wipe="2")
        machine.run("takes an empty disk by order", True, installs)
        machine.run("and makes a new /var there", False, starts("third", makes))

        # After this the firmware keeps the network first, so it comes after the
        # tests of a node that starts from its disk.
        left("follows an order once", "third")
        server.stop()

        # Anyone on the network can answer the machine first.
        server = CrucibleServer(program, image, keys, ours, "br0", BOOT, 80)
        server.serve(machine.id, third)
        order(server, reinstall="2", wipe="3")
        left("follows no other server's orders", "third", "not following the server's orders")

        machine.replace_disk()
        before = digest(machine.disk)
        machine.run("refuses an empty disk when there was a /var", True, refuses("has the key of a node's /var"))
        server.stop()
        assert digest(machine.disk) == before, "a disk that was refused was changed"
        assert digest(machine.data) == data, "a disk with data on it was changed"
    print("PASS a disk with data on it was never changed", flush=True)


if __name__ == "__main__":
    main()
