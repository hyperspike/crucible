#!/usr/bin/env python3
"""Checks that a node keeps its /var when its TPM is replaced.

    transfer.py <image dir> <key dir>

Runs in the tools container (`make node-test-install`). A machine is installed,
then gets another TPM, as it would with a new mainboard. The site's offline
recovery key has to give it the disk's key.
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from attest import TOKEN, CrucibleServer
from install import BOOT, MAC, NODE, PANIC, Machine, installs, network, refuses, starts
from vm import Site, machine_id


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    crucible = image / "crucible"
    network()

    def cli(*args):
        return subprocess.run([crucible, "recovery", *args], capture_output=True, text=True)

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        site, private = Site(work / "site"), work / "recovery.key"
        recovery = cli("keygen", "--private-key-out", private).stdout.strip()
        machine = Machine(work, keys)
        server = CrucibleServer(crucible, image, keys, site, "br0", BOOT, 80)

        def give(**secrets):
            (server.secrets / f"{machine.id}.json").write_text(json.dumps(secrets))

        def serve(hostname):
            config = {
                "hostname": hostname, "installDisk": {"minSize": 1 << 30}, "recoveryKey": recovery,
                "network": {"interfaces": [{"name": "node0", "mac": MAC, "addresses": [f"{NODE}/24"]}]},
                "secrets": {"url": f"http://{BOOT}", "key": server.public()},
                # There's no cluster, so it never gets further than this.
                "kubeadm": {"action": "Join", "config": "${CRUCIBLE_JOIN_TOKEN}"},
            }
            (server.work / f"{machine.id}.json").write_text(site.sign(machine.id, 1, config))

        serve("before")
        give(joinToken=TOKEN)
        machine.run("installs a node", True, installs)
        machine.run("which leaves a recovery record", False,
                    starts("before", "the site's recovery key can open /var"))
        old = machine.id

        shutil.rmtree(work / "tpm")
        machine.id = machine_id(work / "tpm")
        assert machine.id != old
        machine.run("with a new TPM, announces the disk's record", True, refuses(f"machines/{machine.id}.json"))
        announced = server.secrets / f"{machine.id}.announced.json"

        wrong = cli("transfer", "--machine", announced, "--to", old, "--private-key", private)
        assert wrong.returncode != 0 and not wrong.stdout, "it was transferred to a machine nobody named"
        made = cli("transfer", "--machine", announced, "--to", machine.id, "--private-key", private)
        assert made.returncode == 0 and old in made.stderr, made.stderr
        blob = json.loads(made.stdout)["spec"]["varKey"]

        serve("after")
        give(joinToken=TOKEN)
        machine.run("is installed again, and keeps its /var", True, installs)

        def takes_over(vm):
            # The site hasn't made the key yet, and the node waits for it.
            assert vm.wait(r"crucible-var: no key for /var yet", PANIC) != PANIC, "it panicked"
            give(joinToken=TOKEN, varKey=blob)
            starts("after", f"got the key of machine {old}'s /var", "took over another machine's /var",
                   "took a newer machine config", "the site's recovery key can open /var")(vm)
        machine.run("waits for the disk's key, and takes over /var", False, takes_over)

        give(joinToken=TOKEN)
        machine.run("opens it alone from then on", False, starts("after", "opened /var with the TPM's key"))
        server.stop()


if __name__ == "__main__":
    main()
