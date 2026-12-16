#!/usr/bin/env python3
"""Checks that a node set to need a key server opens /var only with one.

    bootkey.py <image dir> <key dir>

Runs in the tools container (`make node-test-install`), with two of `crucible
keyserver` on the node's network.
"""

import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from install import BOOT, MAC, NODE, Machine, network, sh
from vm import PANIC, Site, make_disk

ON = "crucible-agent: from now on it takes a key server to open /var"
OPENED = r"crucible-var: opened /var with the TPM's key and a key server's"
ALONE = r"crucible-var: opened /var with the TPM's key\s"
WAITING = r"crucible-var: no key for /var yet"
CONFIGURED = r"crucible-agent: worker1 is configured"


class KeyServer:
    def __init__(self, crucible, work, clusters, port):
        self.url, self.clusters = f"http://{BOOT}:{port}", clusters
        self.crucible, self.work, self.process = crucible, work, None
        self.keys, self.key, self.log = work / f"keys-{port}", work / f"key-{port}", work / f"log-{port}"
        self.keys.mkdir(mode=0o700)
        sh("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.key)
        self.start()
        self.public = re.search(r'msg="serving boot keys".* key="?([A-Za-z0-9+/=]+)', self.log.read_text())[1]

    def start(self):
        self.process = subprocess.Popen(
            [self.crucible, "keyserver", "--address", self.url.removeprefix("http://"), "--key", self.key,
             "--clusters", self.clusters, "--keys", self.keys], stderr=open(self.log, "wb"))
        for _ in range(100):
            if "serving boot keys" in self.log.read_text():
                return
            assert self.process.poll() is None, self.log.read_text()
            time.sleep(0.1)
        raise AssertionError("crucible keyserver didn't start")

    def stop(self):
        self.process.terminate()
        self.process.wait()


def stop_vm(vm):
    vm.ctrl_alt_delete()
    vm.wait_down()


def starts(*says, never=()):
    def check(vm):
        assert vm.wait(CONFIGURED, PANIC) == CONFIGURED, "it panicked"
        for text in says:
            assert re.search(text, vm.output()), f"it never said {text!r}"
        for text in never:
            assert not re.search(text, vm.output()), f"it said {text!r}"
        stop_vm(vm)
    return check


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    crucible = image / "crucible"
    network()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        clusters = work / "clusters"
        clusters.mkdir()
        machine, site = Machine(work, keys), Site(work / "site")
        sh("openssl", "ec", "-in", work / "site", "-pubout", "-out", work / "site.pub")
        recovery = subprocess.run([crucible, "recovery", "keygen", "--private-key-out", work / "recovery.key"],
                                  check=True, capture_output=True, text=True).stdout.strip()

        def accept(*machines):
            out = subprocess.run(
                [crucible, "keyserver", "cluster-file", "--site-key", work / "site.pub", "--kernel-certificate",
                 keys / "db.crt", "--kernel", image / "kernel.signed.efi",
                 *[a for m in machines for a in ("--machine", m)]], check=True, capture_output=True).stdout
            (clusters / "test.json").write_bytes(out)

        accept(machine.id)
        one, two = (KeyServer(crucible, work, clusters, port) for port in (8081, 8082))

        def config(serial, **boot_key):
            path = work / "config"
            path.write_text(site.sign(machine.id, serial, {
                "hostname": "worker1", "recoveryKey": recovery,
                "network": {"interfaces": [{"name": "node0", "mac": MAC, "addresses": [f"{NODE}/24"]}]},
                "kubeadm": {"action": "Join", "config": ""}, **boot_key}))
            return path

        def put(path):
            """Leaves a config as a reinstall would."""
            sh("mcopy", "-o", "-i", f"{machine.disk}@@1M", path, "::/crucible/machine.json")

        servers = [{"url": s.url, "key": s.public} for s in (one, two)]
        make_disk(image, "kernel.signed.efi", machine.disk, 512, config(1, bootKey={"servers": servers}))

        two.stop()
        machine.run("needs a key server once one has its key", False,
                    starts(ON, f"{one.url} has this node's boot key", f"{two.url} doesn't have this node's boot key"))
        assert list(one.keys.rglob("*")) and not list(two.keys.rglob("*")), "the wrong server has the key"

        two.start()
        machine.run("opens /var with it, and gives it to the other server", False,
                    starts(OPENED, f"{two.url} has this node's boot key", never=[ON]))

        one.stop()
        machine.run("opens /var with the other server alone", False, starts(OPENED))

        two.stop()

        def waits(vm):
            assert vm.wait(WAITING, CONFIGURED, PANIC) == WAITING, "it didn't wait"
            time.sleep(10)
            assert "starting services" not in vm.output(), "it started without a key"
            assert not re.search(PANIC, vm.output()), "it panicked"
            one.start()
            starts(OPENED)(vm)
        machine.run("waits for a server when both are down", False, waits)

        # The network and the servers are there, but the site withdrew it.
        accept("ab" * 32)

        def refused(vm):
            assert vm.wait(WAITING, CONFIGURED, PANIC) == WAITING, "it didn't wait"
            time.sleep(20)
            assert "starting services" not in vm.output(), "it started without a key"
            assert "403" in vm.output(), "no server refused it"
        machine.run("stays shut once it's withdrawn", False, refused)
        accept(machine.id)

        put(config(2))
        machine.run("refuses a config that names no server", False,
                    starts(OPENED, "refusing the newer machine config: this node needs a key server"))

        put(config(3, bootKey={"servers": servers, "required": False}))
        machine.run("stops needing one when the config says so", False,
                    starts(OPENED, "crucible-agent: the TPM alone opens /var again"))
        one.stop()
        machine.run("and opens /var alone from then on", False, starts(ALONE, never=[WAITING, OPENED]))


if __name__ == "__main__":
    main()
