#!/usr/bin/env python3
"""Checks that a node gets its join token by attesting, and no other way.

    attest.py <image dir> <key dir> [<crucible>]

Runs in the tools container. Given the CLI (`make node-test-install`), it runs
`crucible netboot` as the server. Without it (`make node-test`), the server is
a stand-in made of tpm2-tools and Python's cryptography, to check the node against other
code than ours. It checks identity, the quote and the site, but not the
firmware's event log.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vm import PANIC, VM, Site, firmware_variables, machine_id, make_disk

TOKEN = "abcdef.0123456789abcdef"  # only ever valid inside these tests
JOINED = r"crucible-agent: attested, and got the join token"
FAILED = r"crucible-agent: get the join token: .*"
P256 = ec.ECDSA(hashes.SHA256())


def b64(data):
    return base64.b64encode(data).decode()


def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def transcript(*parts):
    return sha256(*(x for p in parts for x in (struct.pack(">Q", len(p)), p)))


def sized(data):
    n = struct.unpack(">H", data[:2])[0]
    return data[2:2 + n], data[2 + n:]


class CrucibleServer:
    """`crucible netboot`, which also checks the firmware's event log."""

    def __init__(self, program, images, keys, site, interface="eth0", address="127.0.0.1", port=18080,
                 makers=None, kubeconfig=None, machines=None, dhcp=(), restore=()):
        """With a kubeconfig, machines are the cluster's. Without, accept() is
        how they're accepted. Machine configs are kept in machines, if it's
        given, for the next server; dhcp is its --dhcp flags, and restore its
        --restore and --seed-key."""
        self.port, self.work = port, Path(tempfile.mkdtemp())
        self.machines = Path(machines) if machines else self.work
        self.secrets = self.work / "secrets"
        self.secrets.mkdir()
        key, public = self.work / "key", self.work / "site"
        self.key = ec.generate_private_key(ec.SECP256R1())
        key.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        public.write_bytes(serialization.load_der_public_key(site.public).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.log = self.work / "log"
        self.process = subprocess.Popen(
            [program, "netboot", "--interface", interface, "--address", f"{address}:{port}", "--images", images,
             "--machines", self.machines, *(["--namespace", "default"] if kubeconfig else ["--secrets", self.secrets]),
             "--secrets-key", key, "--site-key", public, *dhcp, *restore,
             "--kernel-certificate", keys / "db.crt", *(["--tpm-makers", makers] if makers else [])], stderr=open(self.log, "wb"),
            env={**os.environ, "KUBECONFIG": str(kubeconfig or "")})
        for _ in range(100):
            if "serving network boots" in self.log.read_text():
                return
            assert self.process.poll() is None, self.log.read_text()
            time.sleep(0.1)
        raise AssertionError("crucible netboot didn't start")

    def accept(self, machine):
        (self.secrets / f"{machine}.json").write_text(json.dumps({"joinToken": TOKEN}))

    def made(self, machine):
        """The CA and the admin's certificate of the cluster a machine made."""
        return [self.secrets / f"{machine}.{name}.crt" for name in ("ca", "admin")]

    def node_admin(self, machine):
        """The machine CA and the node admin's certificate, for crucible node."""
        return [self.secrets / f"{machine}.{name}.crt" for name in ("machine-ca", "node-admin")]

    def serve(self, machine, config):
        """Gives a machine its config when it boots the installer."""
        (self.machines / f"{machine}.json").write_text(config)

    def withdraw(self, machine):
        """Takes a machine's config away, as a site does with a machine that's
        gone."""
        (self.machines / f"{machine}.json").unlink(missing_ok=True)

    def public(self):
        return public_key(self.key)

    @property
    def refused(self):
        found = re.findall(r"refused a node.*", self.log.read_text())
        return found[-1] if found else None

    def stop(self):
        self.process.terminate()
        self.process.wait()
        shutil.rmtree(self.work)


def public_key(key):
    return b64(key.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo))


class Server:
    """Knows one machine and one site. `refused` says why it refused."""

    def __init__(self, machine, site):
        self.machine, self.site = machine, site
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.refused, self.sessions = None, {}
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                try:
                    step = {"/v1/attest/begin": server.begin, "/v1/attest/finish": server.finish}[self.path]
                    status, answer = 200, step(body)
                except (AssertionError, InvalidSignature) as e:
                    server.refused = repr(e)
                    status, answer = 403, b"{}"
                self.send_response(status)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *args):
                pass

        self.http = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.http.server_port
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def public(self):
        return public_key(self.key)

    def stop(self):
        self.http.shutdown()

    def begin(self, body):
        asked = json.loads(body)
        ek, ak = base64.b64decode(asked["endorsementKey"]), base64.b64decode(asked["attestationKey"])
        assert hashlib.sha256(ek).hexdigest() == self.machine, "not an accepted machine"
        assert ak[:8] == bytes.fromhex("0023000b00050072"), "not an attestation key"
        secret = os.urandom(32)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "ek").write_bytes(struct.pack(">H", len(ek)) + ek)
            (tmp / "secret").write_bytes(secret)
            subprocess.run(["tpm2_makecredential", "-T", "none", "-u", tmp / "ek", "-s", tmp / "secret",
                            "-n", "000b" + hashlib.sha256(ak).hexdigest(), "-o", tmp / "out"],
                           check=True, capture_output=True)
            blob = (tmp / "out").read_bytes()[8:]  # after a magic number and a version
        split = 2 + struct.unpack(">H", blob[:2])[0]
        assert len(base64.b64decode(asked["nonce"])) == 32, "nothing fresh from the node"
        said = transcript(body, b"one", blob[:split], blob[split:])
        answer = json.dumps({"session": "one", "credential": b64(blob[:split]), "secret": b64(blob[split:]),
                             "signature": b64(self.key.sign(b"crucible attest v1 begin\n" + said, P256))}).encode()
        self.sessions["one"] = (ak, secret, body, answer)
        return answer

    def finish(self, body):
        asked = json.loads(body)
        ak, secret, *before = self.sessions.pop(asked["session"])
        quote, signature = base64.b64decode(asked["quote"]), base64.b64decode(asked["signature"])
        # The key is at the end of a TPMT_PUBLIC, the signature after its algorithms.
        x, rest = sized(ak[-68:])
        y, _ = sized(rest)
        r, rest = sized(signature[4:])
        s, _ = sized(rest)
        key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1())
        key.public_key().verify(encode_dss_signature(int.from_bytes(r, "big"), int.from_bytes(s, "big")), quote, P256)
        assert quote[:6] == b"\xffTCG\x80\x18", "not a quote"
        _, rest = sized(quote[6:])  # who signed it
        extra, rest = sized(rest)
        assert extra == sha256(b"crucible attest v1 quote\n", secret), "not this session's"
        rest = rest[17 + 8:]  # the clock and the firmware's version
        assert rest[:10] == bytes.fromhex("00000001000b03ff4000"), "other PCRs"
        pcrs = [base64.b64decode(p) for p in asked["pcrs"]]
        assert len(pcrs) == 9 and sized(rest[10:])[0] == sha256(*pcrs), "not the quoted PCRs"
        assert base64.b64decode(asked["eventLog"]), "no event log"
        assert pcrs[8] == sha256(bytes(32), sha256(self.site.public)), "another site's node"

        t = transcript(*before, body)
        sealing = HKDF(hashes.SHA256(), 32, t, b"crucible attest v1 answer").derive(secret)
        sealed = AESGCM(sealing).encrypt(bytes(12), json.dumps({"joinToken": TOKEN}).encode(), None)
        signed = self.key.sign(b"crucible attest v1 answer\n" + t + sealed, P256)
        return json.dumps({"sealed": b64(sealed), "signature": b64(signed)}).encode()


def config(port, key):
    api = "kubeadm.k8s.io/v1beta4"
    join = {"apiVersion": api, "kind": "JoinConfiguration",
            "nodeRegistration": {"criSocket": "unix:///run/crio/crio.sock", "name": "worker1"},
            "discovery": {"bootstrapToken": {"apiServerEndpoint": "10.0.2.2:1", "token": "${CRUCIBLE_JOIN_TOKEN}",
                                             "caCertHashes": ["sha256:" + "0" * 64]}}}
    # QEMU's own network, where 10.0.2.2 is this container's loopback.
    return {"hostname": "worker1",
            "network": {"interfaces": [{"name": "node0", "mac": "52:54:00:10:10:01", "addresses": ["10.0.2.15/24"],
                                        "gateway": "10.0.2.2"}]},
            "kubeadm": {"action": "Join", "config": json.dumps(join)},
            "secrets": {"url": f"http://10.0.2.2:{port}", "key": key}}


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    program = sys.argv[3] if len(sys.argv) > 3 else None
    failed = False
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        machine = machine_id(tmp / "new")  # its TPM as it left the factory
        ours, theirs = Site(tmp / "ours"), Site(tmp / "theirs")
        nic = ["-netdev", "user,id=n", "-device", "virtio-net-pci,netdev=n,mac=52:54:00:10:10:01"]

        def case(name, config_site, accepted, key, log, refusal, boots=1, images=image):
            nonlocal failed
            start = time.monotonic()
            if program:
                server = CrucibleServer(program, images, keys, ours)
                server.accept(accepted)
            else:
                server = Server(accepted, ours)
            work = tmp / name.replace(" ", "-")
            work.mkdir()
            shutil.copytree(tmp / "new", work / "tpm")
            document = config(server.port, key or server.public())
            (work / "config").write_text(config_site.sign(machine, 1, document))
            make_disk(image, "kernel.signed.efi", work / "disk", 2048, work / "config")
            firmware_variables(keys, work / "vars")
            for _ in range(boots):
                (work / "qmp").unlink(missing_ok=True)
                vm = VM(work, work / "disk", work / "vars", memory=1536, nic=nic)
                try:
                    saw = vm.wait(JOINED, FAILED, PANIC)
                    assert saw == (FAILED if log else JOINED), f"it did the opposite; the server: {server.refused}"
                    assert not log or log in vm.output(), f"it never said {log!r}"
                    assert (refusal or "None") in str(server.refused), f"the server said {server.refused}"
                    if not log:
                        vm.wait(r"crucible-agent: running kubeadm join")
                        assert TOKEN not in vm.output(), "the token is in the log"
                    print(f"PASS {name} ({time.monotonic() - start:.0f}s)", flush=True)
                    if server.refused:
                        print(f"     the server: {server.refused}", flush=True)
                except AssertionError as e:
                    failed = True
                    print(f"FAIL {name}: {e}\n--- console ---\n{vm.output()[-8000:]}", flush=True)
                finally:
                    vm.stop()
            server.stop()

        # The second boot shows that a reset lets a node that never joined try again.
        case("an accepted node gets its token", ours, machine, None, None, None, boots=2)
        case("an unknown machine gets nothing", ours, "0" * 64, None, "403", "accepted")
        case("a node taken over by another site gets nothing", theirs, machine, None, "403", "site")
        if program:
            # The server knows a release whose kernel isn't the one that runs.
            release = tmp / "release"
            release.mkdir()
            for name in ("root.erofs", "installer.signed.efi"):
                (release / name).symlink_to(image / name)
            (release / "kernel.signed.efi").symlink_to(image / "installer.signed.efi")
            case("a kernel of another release gets nothing", ours, machine, None, "403", "isn't a current kernel",
                 images=release)
        case("a node believes only its site's server", ours, machine, public_key(ec.generate_private_key(ec.SECP256R1())),
             "isn't from the site's secrets server", None)
    sys.exit(failed)


if __name__ == "__main__":
    main()
