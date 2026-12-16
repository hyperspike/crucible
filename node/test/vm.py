"""UEFI VMs that run a node image, for the tests beside this file."""

import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIRMWARE = Path("/usr/share/OVMF")
OWNER = "2f4d9c1e-6a53-4b0f-9b57-6f0f3a6d8c21"  # an arbitrary owner GUID for our key
KVM = os.access("/dev/kvm", os.R_OK | os.W_OK)
TIMEOUT = 120 if KVM else 600
# By default an emulated VM caches up to 1 GiB of translated code besides its
# memory, too much for three of them in Docker Desktop.
ACCEL = "kvm" if KVM else "tcg,tb-size=256"
PANIC = r"Kernel panic - not syncing"


class VM:
    """A VM with its serial console in a file. Its software TPM keeps its state
    in the directory tpm, or it has none if that's None."""

    def __init__(self, work, disk, variables, cpus=2, memory=1024, nic=(), tpm="tpm"):
        self.console = work / "console"
        self.console.write_bytes(b"")
        qmp = work / "qmp"
        self.tpm, device = None, []
        if tpm:
            state, control = work / tpm, work / "tpm.sock"
            state.mkdir(exist_ok=True)
            control.unlink(missing_ok=True)
            self.tpm = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}", "--terminate",
                                         "--ctrl", f"type=unixio,path={control}"])
            while not control.exists():
                assert self.tpm.poll() is None, "swtpm didn't start"
                time.sleep(0.05)
            device = ["-chardev", f"socket,id=tpm,path={control}", "-tpmdev", "emulator,id=tpm0,chardev=tpm",
                      "-device", "tpm-crb,tpmdev=tpm0"]
        self.process = subprocess.Popen([
            "qemu-system-x86_64", "-nodefaults", "-display", "none", "-no-reboot",
            "-machine", "q35,smm=on", "-accel", ACCEL,
            "-cpu", "host" if KVM else "max", "-smp", str(cpus), "-m", str(memory),
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.secboot.fd",
            "-drive", f"if=pflash,format=raw,unit=1,file={variables}",
            "-drive", f"if=none,id=disk,format=raw,file={disk}",
            "-device", "virtio-blk-pci,drive=disk",
            *device, *nic,
            "-serial", f"file:{self.console}", "-qmp", f"unix:{qmp},server,wait=off",
        ])
        while not qmp.exists():
            assert self.process.poll() is None, "QEMU didn't start"
            time.sleep(0.05)
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.connect(str(qmp))
        self.replies = self.socket.makefile()
        self.replies.readline()
        self.command("qmp_capabilities")

    def command(self, name, **arguments):
        self.socket.sendall(json.dumps({"execute": name, "arguments": arguments}).encode() + b"\n")
        while True:
            reply = json.loads(self.replies.readline())
            if "event" not in reply:
                assert "error" not in reply, reply
                return

    def output(self):
        return self.console.read_text(errors="replace")

    def wait(self, *patterns, timeout=TIMEOUT):
        """Waits for one of the patterns, and returns the one it saw."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            # Once QEMU has exited, what it wrote last still has to be read.
            exited = self.process.poll() is not None
            for pattern in patterns:
                if re.search(pattern, self.output()):
                    return pattern
            if exited:
                break
            time.sleep(0.2)
        raise AssertionError(f"never saw {' or '.join(patterns)}")

    def stop(self):
        self.process.kill()
        self.process.wait()
        if self.tpm:
            self.tpm.kill()
            self.tpm.wait()

    def ctrl_alt_delete(self):
        """Asks crucible-init to reboot."""
        self.command("send-key", keys=[{"type": "qcode", "data": k} for k in ("ctrl", "alt", "delete")])

    def wait_down(self):
        """Waits for QEMU to exit after a clean shutdown."""
        self.wait(r"crucible-init: going down")
        assert self.process.wait(TIMEOUT) == 0, "QEMU failed"
        assert "/var unmounted" in self.output(), "/var wasn't unmounted"


def firmware_variables(keys, path, *others):
    """Makes a variable store with Secure Boot on and only our key enrolled,
    and any other certificates given."""
    shutil.copy(FIRMWARE / "OVMF_VARS_4M.fd", path)
    cert = str(keys / "db.crt")
    subprocess.run(["virt-fw-vars", "--loglevel", "ERROR", "--inplace", path,
                    "--set-pk", OWNER, cert, "--add-kek", OWNER, cert,
                    "--add-db", OWNER, cert, *(a for c in others for a in ("--add-db", OWNER, str(c))), "--sb"],
                   check=True)


def make_disk(image, kernel, disk, *var):
    """Makes a disk, with /var's size in MiB and a machine config if given."""
    subprocess.run(["sh", HERE.parent / "image/disk.sh", image, image / kernel, disk, *map(str, var)], check=True)
