"""A BMC for a VM: as much of Redfish as crucible-operator uses, with a
certificate of its own making."""

import base64
import json
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SYSTEM = "/redfish/v1/Systems/1"
RESET = f"{SYSTEM}/Actions/ComputerSystem.Reset"
LOGIN = ("admin", "a BMC's password")


class BMC:
    """Runs a cluster.Node from here on. It also starts it again when its OS
    reboots, where QEMU only exits."""

    def __init__(self, node, port):
        self.node, self.port = node, port
        self.on, self.network = True, False
        self.said = []
        self.lock = threading.Lock()
        self.done = threading.Event()
        key, certificate = node.work / "bmc.key", node.work / "bmc.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=a BMC", "-days", "2",
                        "-keyout", key, "-out", certificate], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        self.server = ThreadingHTTPServer(("127.0.0.1", port), self.handler())
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.watcher = threading.Thread(target=self.watch, daemon=True)
        self.watcher.start()

    @property
    def address(self):
        return f"https://127.0.0.1:{self.port}"

    def watch(self):
        while not self.done.wait(0.5):
            with self.lock:
                if self.on and self.node.vm.process.poll() is not None:
                    self.start()

    def start(self):
        self.node.vm.stop()
        # Only for one boot.
        network, self.network = self.network, False
        # It may be the installer that's next, whoever asked for that.
        self.node.start(network=network, installer=True)

    def cut(self):
        """The power goes."""
        with self.lock:
            self.on = False
            self.node.vm.stop()

    def reset(self, how):
        with self.lock:
            assert how == ("ForceRestart" if self.on else "On"), f"{how} while it's {'on' if self.on else 'off'}"
            self.said.append(f"{how}, from the network" if self.network else how)
            self.on = True
            self.start()

    def stop(self):
        """Leaves the VM as it is."""
        self.done.set()
        self.watcher.join()
        self.server.shutdown()
        self.server.server_close()

    def handler(bmc):
        class Handler(BaseHTTPRequestHandler):
            def answer(self, code, body=None):
                content = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def allowed(self):
                expected = "Basic " + base64.b64encode(":".join(LOGIN).encode()).decode()
                if self.headers.get("Authorization") == expected:
                    return True
                self.answer(401)
                return False

            def body(self):
                return json.loads(self.rfile.read(int(self.headers["Content-Length"])))

            def do_GET(self):
                if not self.allowed():
                    return
                if self.path == "/redfish/v1/Systems":
                    self.answer(200, {"Members": [{"@odata.id": SYSTEM}]})
                elif self.path == SYSTEM:
                    self.answer(200, {
                        "SerialNumber": bmc.node.name, "PowerState": "On" if bmc.on else "Off",
                        "Boot": {"BootSourceOverrideTarget@Redfish.AllowableValues": ["None", "Pxe", "Hdd", "UefiHttp"]},
                        "Actions": {"#ComputerSystem.Reset": {
                            "target": RESET, "ResetType@Redfish.AllowableValues": ["On", "ForceOff", "ForceRestart"]}}})
                else:
                    self.answer(404)

            def do_PATCH(self):
                if self.allowed():
                    assert self.path == SYSTEM, self.path
                    boot = self.body()["Boot"]
                    assert boot == {"BootSourceOverrideEnabled": "Once", "BootSourceOverrideTarget": "UefiHttp"}, boot
                    bmc.network = True
                    self.answer(204)

            def do_POST(self):
                if self.allowed():
                    assert self.path == RESET, self.path
                    bmc.reset(self.body()["ResetType"])
                    self.answer(204)

            def log_message(self, *_):
                pass

        return Handler


def wait_for(bmc, said, timeout):
    """Waits until the BMC was told these things, and nothing else."""
    deadline = time.monotonic() + timeout
    while bmc.said != said:
        assert bmc.said == said[:len(bmc.said)], f"the BMC was told {bmc.said}"
        assert time.monotonic() < deadline, f"the BMC was only told {bmc.said}"
        time.sleep(1)
