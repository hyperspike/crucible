#!/usr/bin/env python3
"""Checks that a node set to need a key server opens /var only with one.

    bootkey.py <image dir> <key dir>

Runs in the tools container (`make node-test-install`), with two of `crucible
keyserver` on the node's network.
"""

import base64
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from install import BOOT, MAC, NODE, Machine, network, sh
from vm import PANIC, Site, make_disk, running_tpm

# Where the TPM keeps the disk's key: as it is, and encrypted with the boot key.
PLAIN, WRAPPED = "0x0180c7b1", "0x0180c7b3"
ON = "crucible-agent: from now on it takes a key server to open /var"
OPENED = r"crucible-var: opened /var with the TPM's key and a key server's"
ALONE = r"crucible-var: opened /var with the TPM's key\s"
OTHER = "10.9.0.77"
WAITING = r"crucible-var: no key for /var yet"
CONFIGURED = r"crucible-agent: worker1 is configured"


def has_address(address):
    """Whether the node answers on an address, if only to refuse."""
    try:
        socket.create_connection((address, 9), timeout=5).close()
    except ConnectionRefusedError:
        return True
    except OSError:
        return False
    return True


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

        # What crucible-operator signs withdrawals with.
        sh("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", work / "withdraw")
        sh("openssl", "ec", "-in", work / "withdraw", "-pubout", "-out", work / "withdraw.pub")

        def accept(*machines):
            out = subprocess.run(
                [crucible, "keyserver", "cluster-file", "--site-key", work / "site.pub", "--kernel-certificate",
                 keys / "db.crt", "--kernel", image / "kernel.signed.efi", "--withdraw-key", work / "withdraw.pub",
                 *[a for m in machines for a in ("--machine", m)]], check=True, capture_output=True).stdout
            (clusters / "test.json").write_bytes(out)

        def withdraw(server, key=work / "withdraw"):
            """Withdraws the machine as crucible-operator does, and returns the
            server's answer's status."""
            what = json.dumps({"cluster": "test", "machine": machine.id, "time": int(time.time())}).encode()
            signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key],
                                       input=b"crucible keyserver v1 withdraw\n" + what,
                                       check=True, capture_output=True).stdout
            body = json.dumps({"withdrawal": base64.b64encode(what).decode(),
                               "signature": base64.b64encode(signature).decode()}).encode()
            request = urllib.request.Request(server.url + "/v1/withdraw", body,
                                             {"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(request, timeout=10) as answer:
                    return answer.status
            except urllib.error.HTTPError as e:
                return e.code

        accept(machine.id)
        one, two = (KeyServer(crucible, work, clusters, port) for port in (8081, 8082))

        def config(serial, address=NODE, **boot_key):
            path = work / "config"
            path.write_text(site.sign(machine.id, serial, {
                "hostname": "worker1", "recoveryKey": recovery,
                "network": {"interfaces": [{"name": "node0", "mac": MAC, "addresses": [f"{address}/24"]}]},
                "kubeadm": {"action": "Join", "config": ""}, **boot_key}))
            return path

        def put(path):
            """Leaves a config as a reinstall would."""
            sh("mcopy", "-o", "-i", f"{machine.disk}@@1M", path, "::/crucible/machine.json")

        def on_esp(*command):
            return subprocess.run([command[0], "-i", f"{machine.disk}@@1M", *command[1:]], capture_output=True)

        def copies():
            return [on_esp("mtype", f"::/crucible/boot-{n}.json").stdout for n in (1, 2)]

        def second_index():
            """Leaves the index for the encrypted key in the TPM, empty, as if
            the power went between two steps of a switch."""
            with running_tpm(work / "tpm") as run, tempfile.TemporaryDirectory() as tmp:
                described = run("tpm2_nvreadpublic", PLAIN)
                policy = re.search(r"authorization policy: ([0-9A-Fa-f]{64})", described)[1]
                Path(f"{tmp}/policy").write_bytes(bytes.fromhex(policy))
                run("tpm2_nvdefine", WRAPPED, "-C", "o", "-s", "100", "-L", f"{tmp}/policy",
                    "-a", "policywrite|policyread|no_da")

        def indexes():
            with running_tpm(work / "tpm") as run:
                held = run("tpm2_getcap", "handles-nv-index").lower()
            return [i for i in (PLAIN, WRAPPED) if i[2:].lstrip("0") in held]

        servers = [{"url": s.url, "key": s.public} for s in (one, two)]
        stranger = {"url": f"http://{BOOT}:8083", "key": base64.b64encode(site.public).decode()}
        make_disk(image, "kernel.signed.efi", machine.disk, 512, config(1))
        machine.run("opens /var alone if it isn't set to", False, starts("crucible-var: made /var", never=[ON]))
        before = work / "before"
        sh("cp", "--sparse=always", machine.disk, before)

        second_index()
        two.stop()
        put(config(2, bootKey={"servers": servers}))
        machine.run("needs a key server once one has its key", False,
                    starts(ALONE, ON, f"{one.url} has this node's boot key",
                           f"{two.url} doesn't have this node's boot key"))
        assert list(one.keys.rglob("*")) and not list(two.keys.rglob("*")), "the wrong server has the key"
        assert indexes() == [WRAPPED], "the TPM still opens /var alone"
        good = copies()
        assert good[0] and good[0] == good[1], "the config isn't on the EFI system partition twice"

        two.start()
        machine.run("opens /var with it, and gives it to the other server", False,
                    starts(OPENED, f"{two.url} has this node's boot key", never=[ON]))

        one.stop()
        short = work / "short"
        short.write_bytes(good[0][:100])
        on_esp("mcopy", "-o", short, "::/crucible/boot-1.json")
        assert copies() == [good[0][:100], good[1]]
        machine.run("opens /var with the other server alone, and a copy cut short", False, starts(OPENED))
        assert copies() == good, "it didn't repair the copy"

        two.stop()
        on_esp("mdel", "::/crucible/boot-2.json")

        def waits(vm):
            assert vm.wait(WAITING, CONFIGURED, PANIC) == WAITING, "it didn't wait"
            time.sleep(10)
            assert "starting services" not in vm.output(), "it started without a key"
            assert not re.search(PANIC, vm.output()), "it panicked"
            one.start()
            starts(OPENED)(vm)
        machine.run("waits for a server when both are down, with one copy gone", False, waits)
        assert copies() == good, "it didn't repair the copy"

        # Two configs, as if the power went between the copies. The first one's
        # server is gone, and its address is someone else's by now.
        other = work / "other"
        other.write_bytes(config(3, address=OTHER, bootKey={"servers": [stranger]}).read_bytes())
        on_esp("mcopy", "-o", other, "::/crucible/boot-1.json")
        assert copies() == [other.read_bytes(), good[1]]

        def one_address(vm):
            assert vm.wait(CONFIGURED, PANIC) == CONFIGURED, "it panicked"
            assert has_address(NODE), "it doesn't have its address"
            assert not has_address(OTHER), "it kept the other config's address"
            starts(OPENED)(vm)
        machine.run("tries both copies, and keeps one's address", False, one_address)
        assert copies() == good, "it kept the copy that didn't work"

        # The network and the servers are there, but the site withdrew it.
        accept("ab" * 32)

        def refused(vm):
            assert vm.wait(WAITING, CONFIGURED, PANIC) == WAITING, "it didn't wait"
            time.sleep(20)
            assert "starting services" not in vm.output(), "it started without a key"
            assert "403" in vm.output(), "no server refused it"
        machine.run("stays shut once it's withdrawn", False, refused)
        accept(machine.id)

        # The cluster withdraws it, which it can only do with its key, and only
        # a person on each key server undoes.
        assert withdraw(one, key=work / "site") == 403, "a key that isn't the cluster's withdrew it"
        assert withdraw(one) == 200
        two.start()
        assert withdraw(two) == 200
        assert withdraw(two) == 200, "saying it again isn't fine"
        machine.run("stays shut once its cluster withdraws it", False, refused)
        for server in (one, two):
            sh(crucible, "keyserver", "restore", "--keys", server.keys, machine.id)
        two.stop()

        put(config(3))
        machine.run("refuses a config that names no server", False,
                    starts(OPENED, "refusing the newer machine config: this node needs a key server"))

        for required in (True, False):
            put(config(4, bootKey={"servers": [stranger], "required": required}))
            machine.run(f"refuses one whose servers don't have its key (required: {required})", False,
                        starts(OPENED, "refusing the newer machine config: none of its key servers has"))
            assert copies() == good, "it let go of the config that opens /var"

        # The disk from before it had a boot key, with the TPM from after.
        shutil.move(before, machine.disk)
        put(config(5, bootKey={"servers": servers}))
        machine.run("gets its boot key back from a server if /var has lost it", False,
                    starts(OPENED, f"got this node's boot key back from {one.url}", never=[ON]))

        # A server that /var doesn't know of, and that only answers once.
        three = KeyServer(crucible, work, clusters, 8084)
        sh("cp", "-r", f"{one.keys}/.", three.keys)
        put(config(6, bootKey={"servers": [{"url": three.url, "key": three.public}]}))

        def answers_once(vm):
            assert vm.wait(OPENED, PANIC) == OPENED, "it panicked"
            three.stop()
            starts(OPENED, "crucible-agent: took a newer machine config")(vm)
        machine.run("takes the config that opened /var, though its server has gone", False, answers_once)

        put(config(7, bootKey={"servers": servers, "required": False}))
        machine.run("stops needing one when the config says so", False,
                    starts(OPENED, "crucible-agent: the TPM alone opens /var again"))
        assert indexes() == [PLAIN]
        second_index()
        one.stop()
        machine.run("and opens /var alone from then on", False, starts(ALONE, never=[WAITING, OPENED]))
        assert indexes() == [PLAIN], "the TPM still has the encrypted key"
        assert copies() == [b"", b""], "the config is still on the EFI system partition"


if __name__ == "__main__":
    main()
