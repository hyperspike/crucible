#!/usr/bin/env python3
"""Makes a cluster of two VMs, and checks that it survives a reboot.

    cluster.py <image dir> <key dir>

Runs in the tools container (`make node-test-cluster`). The VMs share a
bridge, 10.10.0.0/24, and reach the internet through the container's NAT to
pull images. There is no CNI plugin yet, so the nodes register but aren't
Ready, and that must be the only reason.
"""

import base64
import hashlib
import json
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter
from pathlib import Path

from vm import KVM, PANIC, VM, firmware_variables, make_disk

KUBERNETES = "v1.37.4"
RUNTIME = "cri-o://1.37.5"
NETWORK = "10.10.0"
TOKEN = "abcdef.0123456789abcdef"  # only ever valid inside this test
MINUTES = 60 * (10 if KVM else 40)
NODES = {"cp1": f"{NETWORK}.11", "worker1": f"{NETWORK}.21"}
CONTROL_PLANE = ["etcd-cp1", "kube-apiserver-cp1", "kube-controller-manager-cp1", "kube-scheduler-cp1"]


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, **kwargs).stdout


def make_network():
    run("ip", "link", "add", "br0", "type", "bridge")
    run("ip", "addr", "add", f"{NETWORK}.1/24", "dev", "br0")
    run("ip", "link", "set", "br0", "up")
    run("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", f"{NETWORK}.0/24", "!", "-o", "br0", "-j", "MASQUERADE")


def tap(index):
    name = f"tap{index}"
    run("ip", "tuntap", "add", name, "mode", "tap")
    run("ip", "link", "set", name, "master", "br0", "up")
    return name


class Cluster:
    """The cluster's CA, made here so the test can sign its own client
    certificate instead of fetching credentials from a node."""

    def __init__(self, work):
        self.work = work
        ca_key, ca = work / "ca.key", work / "ca.crt"
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=kubernetes",
            "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
            "-keyout", ca_key, "-out", ca)
        run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/O=system:masters/CN=test",
            "-keyout", work / "admin.key", "-out", work / "admin.csr")
        (work / "ext").write_text("extendedKeyUsage=clientAuth\n")
        run("openssl", "x509", "-req", "-in", work / "admin.csr", "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
            "-days", "2", "-extfile", work / "ext", "-out", work / "admin.crt")
        self.ca = {"cert": ca.read_text(), "key": ca_key.read_text()}
        public = run("openssl", "x509", "-in", ca, "-noout", "-pubkey").decode()
        der = base64.b64decode("".join(public.splitlines()[1:-1]))
        self.ca_hash = "sha256:" + hashlib.sha256(der).hexdigest()
        self.tls = ssl.create_default_context(cafile=str(ca))
        self.tls.load_cert_chain(work / "admin.crt", work / "admin.key")

    def get(self, path):
        with urllib.request.urlopen(f"https://{NODES['cp1']}:6443{path}", context=self.tls, timeout=15) as r:
            return json.load(r)

    def kubeadm(self, name):
        timeouts = {"controlPlaneComponentHealthCheck": "20m", "kubeletHealthCheck": "10m", "discovery": "10m",
                    "tlsBootstrap": "10m", "kubernetesAPICall": "5m", "etcdAPICall": "5m"}
        registration = {"criSocket": "unix:///run/crio/crio.sock", "name": name}
        api = "kubeadm.k8s.io/v1beta4"
        kubelet = {"apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration",
                   "cgroupDriver": "cgroupfs"}
        if name == "cp1":
            documents = [
                {"apiVersion": api, "kind": "InitConfiguration", "nodeRegistration": registration,
                 "localAPIEndpoint": {"advertiseAddress": NODES[name]},
                 "bootstrapTokens": [{"token": TOKEN, "ttl": "2h"}], "timeouts": timeouts},
                # CoreDNS is an add-on the seed installs, and Cilium
                # replaces kube-proxy.
                {"apiVersion": api, "kind": "ClusterConfiguration", "kubernetesVersion": KUBERNETES,
                 "controlPlaneEndpoint": f"{NODES[name]}:6443",
                 "proxy": {"disabled": True}, "dns": {"disabled": True}},
                kubelet,
            ]
        else:
            documents = [
                {"apiVersion": api, "kind": "JoinConfiguration", "nodeRegistration": registration, "timeouts": timeouts,
                 "discovery": {"bootstrapToken": {"apiServerEndpoint": f"{NODES['cp1']}:6443", "token": TOKEN,
                                                  "caCertHashes": [self.ca_hash]}}},
            ]
        return "\n---\n".join(json.dumps(d) for d in documents)  # JSON is YAML


class Node:
    def __init__(self, cluster, image, keys, index, name):
        self.name, self.address = name, NODES[name]
        self.work = cluster.work / name
        files = self.work / "var"
        config = files / "lib/crucible/machine.json"
        config.parent.mkdir(parents=True)
        mac = f"52:54:00:10:10:{index:02x}"
        nameservers = re.findall(r"^nameserver\s+([\d.]+)$", Path("/etc/resolv.conf").read_text(), re.M)
        config.touch(0o600)
        config.write_text(json.dumps({
            "hostname": name,
            "network": {
                "interfaces": [{"name": "node0", "mac": mac, "addresses": [f"{self.address}/24"],
                                "gateway": f"{NETWORK}.1"}],
                "nameservers": nameservers,
            },
            "kubeadm": {"action": "Init" if name == "cp1" else "Join", "config": cluster.kubeadm(name),
                        "ca": cluster.ca if name == "cp1" else None},
        }))
        self.disk, self.variables = self.work / "disk", self.work / "vars"
        make_disk(image, "kernel.signed.efi", self.disk, 8192, files)
        firmware_variables(keys, self.variables)
        self.nic = ["-netdev", f"tap,id=n0,ifname={tap(index)},script=no,downscript=no",
                    "-device", f"virtio-net-pci,netdev=n0,mac={mac}"]
        self.vm = None

    def start(self):
        (self.work / "qmp").unlink(missing_ok=True)
        memory = 3072 if self.name == "cp1" else 1536
        self.vm = VM(self.work, self.disk, self.variables, cpus=4 if self.name == "cp1" else 2, memory=memory,
                     nic=self.nic)

    def check(self):
        output = self.vm.output()
        assert not re.search(PANIC, output), f"{self.name} panicked"
        assert self.vm.process.poll() is None, f"{self.name} stopped"
        # What keeps failing won't fix itself, and the deadline is far away.
        failures = Counter(re.findall(r"crucible-init: (\S+) exited: |crucible-agent: (bootstrap): ", output))
        for names, count in failures.items():
            assert count < 8, f"{''.join(names)} failed {count} times on {self.name}"


def eventually(what, check, nodes):
    """Retries a check until it passes, for as long as every node runs."""
    deadline = time.monotonic() + MINUTES
    while True:
        for n in nodes:
            n.check()
        try:
            return check()
        except (AssertionError, OSError, KeyError, ValueError) as e:
            if time.monotonic() > deadline:
                raise AssertionError(f"{what}: {e!r}") from e
        time.sleep(2)


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as tmp:
        cluster = Cluster(Path(tmp))
        make_network()
        nodes = [Node(cluster, image, keys, i, name) for i, name in enumerate(NODES, 1)]
        start = time.monotonic()

        def step(message):
            print(f"PASS {message} ({time.monotonic() - start:.0f}s)", flush=True)

        def registered():
            found = {n["metadata"]["name"]: n for n in cluster.get("/api/v1/nodes")["items"]}
            assert found.keys() == NODES.keys(), f"nodes are {list(found)}"
            for name, node in found.items():
                info = node["status"]["nodeInfo"]
                assert (info["kubeletVersion"], info["containerRuntimeVersion"]) == (KUBERNETES, RUNTIME), info
                addresses = {a["type"]: a["address"] for a in node["status"]["addresses"]}
                assert addresses["InternalIP"] == NODES[name], addresses
                ready = next(c for c in node["status"]["conditions"] if c["type"] == "Ready")
                assert ready["status"] == "False" and "cni" in ready["message"].lower(), ready
            return {name: node["metadata"]["uid"] for name, node in found.items()}

        def control_plane():
            pods = {p["metadata"]["name"]: p["status"] for p in cluster.get("/api/v1/namespaces/kube-system/pods")["items"]}
            for name in CONTROL_PLANE:
                assert pods[name]["phase"] == "Running", f"{name} is {pods[name]['phase']}"
                assert all(c["ready"] for c in pods[name]["containerStatuses"]), f"{name} isn't ready"

        def renewed(name, before):
            lease = cluster.get(f"/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/{name}")
            assert lease["spec"]["renewTime"] > before, f"{name}'s lease is from {lease['spec']['renewTime']}"

        try:
            for n in nodes:
                n.start()
            uids = eventually("nodes register", registered, nodes)
            step("both nodes joined")
            eventually("control plane runs", control_plane, nodes)
            step("the control plane is ready")
            for n in nodes:
                n.vm.wait(r"crucible-agent: node is up", timeout=MINUTES)
            step("every service is up")

            for n in nodes:
                n.vm.ctrl_alt_delete()
            step("both nodes shut down cleanly")
            rebooted = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
            for n in nodes:
                n.start()
            for n in nodes:
                eventually("leases are renewed", lambda n=n: renewed(n.name, rebooted), nodes)
            assert eventually("nodes return", registered, nodes) == uids, "the nodes registered anew"
            eventually("control plane returns", control_plane, nodes)
            for n in nodes:
                n.vm.wait(r"crucible-agent: node is up", timeout=MINUTES)
                assert "running kubeadm" not in n.vm.output(), f"{n.name} ran kubeadm again"
            step("the cluster came back after a reboot")
        except AssertionError as e:
            print(f"FAIL: {e}")
            for n in nodes:
                # CRI-O logs its whole configuration each time it starts.
                lines = [l[:400] for l in n.vm.output().splitlines() if "CRI-O configuration" not in l] if n.vm else []
                print(f"--- {n.name} ---", *lines[-120:], sep="\n", flush=True)
            sys.exit(1)
        finally:
            for n in nodes:
                if n.vm:
                    n.vm.stop()


if __name__ == "__main__":
    main()
