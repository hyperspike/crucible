"""UEFI VMs that run a node image, for the tests beside this file."""

import base64
import contextlib
import datetime
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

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

    def __init__(self, work, disk, variables, cpus=2, memory=1024, nic=(), tpm="tpm", disk_order=None, disks=()):
        """disks are more disks, as (file, serial number) pairs."""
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
            "-device", "virtio-blk-pci,drive=disk" + (f",bootindex={disk_order}" if disk_order else ""),
            *[a for i, (file, serial) in enumerate(disks)
              for a in ("-drive", f"if=none,id=disk{i},format=raw,file={file}",
                        "-device", f"virtio-blk-pci,drive=disk{i},serial={serial}")],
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
            seen = self.output()
            if not exited:
                # Without a line that's still being printed: the caller looks
                # for the rest of it next.
                seen = seen[:seen.rfind("\n") + 1]
            for pattern in patterns:
                if re.search(pattern, seen):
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


@contextlib.contextmanager
def running_tpm(state):
    """The machine's software TPM, for tpm2-tools while the machine is off."""
    state.mkdir(exist_ok=True)
    tpm = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}", "--server",
                            "type=tcp,port=2321", "--ctrl", "type=tcp,port=2322", "--flags",
                            "not-need-init,startup-clear"])

    def run(tool, *arguments):
        for attempt in range(50):
            done = subprocess.run([tool, "-T", "swtpm:host=127.0.0.1,port=2321", *arguments],
                                  capture_output=True, text=True)
            if done.returncode == 0:
                return done.stdout
            time.sleep(0.1)
        raise AssertionError(done.stderr)

    try:
        yield run
    finally:
        tpm.kill()
        tpm.wait()


def machine_id(state):
    """Makes a machine's software TPM in the directory, and returns what the
    node will call the machine. tpm2-tools works it out, not our own code."""
    with running_tpm(state) as run, tempfile.TemporaryDirectory() as tmp:
        run("tpm2_createek", "-G", "ecc", "-c", f"{tmp}/context", "-u", f"{tmp}/public")
        # A TPM2B_PUBLIC: two bytes of length, then what the name covers.
        return hashlib.sha256(Path(f"{tmp}/public").read_bytes()[2:]).hexdigest()


def certify_tpm(state, makers):
    """Stores a certificate for the endorsement key in the TPM, as its maker
    would, and writes that maker's own."""
    when = {"not_valid_before": datetime.datetime(2020, 1, 1), "not_valid_after": datetime.datetime(2049, 1, 1)}
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a TPM maker")])
    key = ec.generate_private_key(ec.SECP256R1())

    def certificate(subject, public, extension, critical):
        builder = x509.CertificateBuilder(issuer_name=name, subject_name=subject, public_key=public,
                                          serial_number=x509.random_serial_number(), **when)
        return builder.add_extension(extension, critical).sign(key, hashes.SHA256())

    root = certificate(name, key.public_key(), x509.BasicConstraints(True, None), True)
    makers.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    with running_tpm(state) as run, tempfile.TemporaryDirectory() as tmp:
        run("tpm2_createek", "-G", "ecc", "-c", f"{tmp}/context", "-u", f"{tmp}/public.pem", "-f", "pem")
        public = serialization.load_pem_public_key(Path(f"{tmp}/public.pem").read_bytes())
        usage = x509.ExtendedKeyUsage([x509.ObjectIdentifier("2.23.133.8.1")])
        der = certificate(x509.Name([]), public, usage, False).public_bytes(serialization.Encoding.DER)
        Path(f"{tmp}/certificate").write_bytes(der)
        index = "0x01c0000a"
        run("tpm2_nvdefine", index, "-C", "o", "-s", str(len(der)), "-a", "ownerwrite|ownerread|authread|no_da")
        run("tpm2_nvwrite", index, "-C", "o", "-i", f"{tmp}/certificate")


class Site:
    """A site's key, which signs machine configs as pkg/machineconfig does."""

    TYPE = "application/vnd.crucible.machine-config.v1+json"

    def __init__(self, path):
        self.key = path
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path], check=True)
        self.public = subprocess.run(["openssl", "ec", "-in", path, "-pubout", "-outform", "DER"], check=True,
                                     capture_output=True).stdout

    def sign(self, machine, serial, config):
        payload = json.dumps({"machine": machine, "serial": serial, "config": config}).encode()
        signed = f"DSSEv1 {len(self.TYPE)} {self.TYPE} {len(payload)} ".encode() + payload
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.key], input=signed, check=True,
                             capture_output=True).stdout
        b64 = lambda b: base64.b64encode(b).decode()
        return json.dumps({"payloadType": self.TYPE, "payload": b64(payload),
                           "signatures": [{"keyid": b64(self.public), "sig": b64(sig)}]})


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
