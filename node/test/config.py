#!/usr/bin/env python3
"""Checks that a node takes no machine config but its site's, for that machine.

    config.py <image dir> <key dir>

Runs in the tools container (`make node-test`). A config can only get onto an
installed node by way of a reinstall, so each case after the first is one:
the disk is new, and the TPM remembers the site and the last config.
"""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from var import HOSTNAME, READ
from vm import PANIC, VM, Site, firmware_variables, machine_id, make_disk

VAR_KEY = "0x180c7b1"  # as in crates/tpm
REFUSED = r"crucible-agent: refusing /var/lib/crucible/machine.json: .*"
CONFIG = {"hostname": HOSTNAME, "network": {"interfaces": []}, "kubeadm": {"action": "Join", "config": ""}}


def forget_var(state):
    """Deletes the key of /var from the TPM, as wiping a machine would."""
    tpm = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}", "--server",
                            "type=tcp,port=2321", "--ctrl", "type=tcp,port=2322", "--flags",
                            "not-need-init,startup-clear"])
    try:
        for _ in range(50):
            done = subprocess.run(["tpm2_nvundefine", "-T", "swtpm:host=127.0.0.1,port=2321", "-C", "o", VAR_KEY],
                                  capture_output=True, text=True)
            if done.returncode == 0:
                return
            time.sleep(0.1)
        raise AssertionError(done.stderr)
    finally:
        tpm.kill()
        tpm.wait()


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    failed = False
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        machine = machine_id(work / "tpm")
        firmware_variables(keys, work / "vars")
        ours, stranger = Site(work / "ours"), Site(work / "stranger")
        changed = json.loads(ours.sign(machine, 9, CONFIG))
        changed["payload"] = json.loads(stranger.sign(machine, 9, CONFIG | {"hostname": "evil"}))["payload"]
        cases = [
            # The machine has no site yet, and a refusal mustn't give it one.
            ("unsigned", json.dumps(CONFIG), "isn't a signed config"),
            ("for another machine", stranger.sign("0" * 64, 1, CONFIG), f"and this is {machine}"),
            ("the first site's", ours.sign(machine, 5, CONFIG), None),
            ("an older one", ours.sign(machine, 4, CONFIG), "this machine has had 5"),
            ("another with the same number", ours.sign(machine, 5, CONFIG | {"hostname": "evil"}), "differs from"),
            ("another site's", stranger.sign(machine, 9, CONFIG), "another site"),
            ("a changed one", json.dumps(changed), "its signature is wrong"),
            ("the same again", ours.sign(machine, 5, CONFIG), None),
            ("a newer one", ours.sign(machine, 6, CONFIG), None),
        ]
        for i, (name, config, refusal) in enumerate(cases):
            start = time.monotonic()
            (work / "config").write_text(config)
            make_disk(image, "kernel.signed.efi", work / "disk", 512, work / "config")
            if i:
                forget_var(work / "tpm")
            (work / "qmp").unlink(missing_ok=True)
            vm = VM(work, work / "disk", work / "vars")
            try:
                # A config that's believed is read, and its hostname refused.
                saw = vm.wait(READ, REFUSED, PANIC)
                assert saw == (REFUSED if refusal else READ), f"it did the opposite: {saw}"
                assert not refusal or refusal in vm.output(), f"it never said {refusal!r}"
                assert f"this is machine {machine}" in vm.output(), "it and tpm2-tools disagree on which machine it is"
                print(f"PASS {'refuses' if refusal else 'takes'} {name} ({time.monotonic() - start:.0f}s)", flush=True)
            except AssertionError as e:
                failed = True
                print(f"FAIL {name}: {e}\n--- console ---\n{vm.output()[-8000:]}", flush=True)
            finally:
                vm.stop()
    sys.exit(failed)


if __name__ == "__main__":
    main()
