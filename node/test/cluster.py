#!/usr/bin/env python3
"""Makes a cluster of three VMs, and checks that it survives a reboot.

    cluster.py <image dir> <key dir>

Runs in the tools container (`make node-test-cluster`). Each VM has a NIC on
the node network, 10.10.0.0/24, which reaches the internet through the
container's NAT to pull images, and one on a storage network that goes
nowhere else. Cilium, Multus, Whereabouts and CoreDNS are applied from
<image dir>/addons, as the seed would.
"""

import base64
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter
from pathlib import Path

from attest import TOKEN, CrucibleServer
from vm import KVM, PANIC, VM, Site, firmware_variables, machine_id, make_disk

KUBERNETES = "v1.37.4"
RUNTIME = "cri-o://1.37.5"
NETWORK = "10.10.0"
MINUTES = 60 * (10 if KVM else 40)
NODES = {"cp1": f"{NETWORK}.11", "worker1": f"{NETWORK}.21", "worker2": f"{NETWORK}.22"}
POD_SUBNET = "10.244.0.0/16"
STORAGE = "192.168.200."  # the range in storage.yaml
ADDONS = {"CRUCIBLE_API_HOST": NODES["cp1"], "CRUCIBLE_API_PORT": "6443", "CRUCIBLE_DNS_SERVICE_IP": "10.96.0.10"}
CONTROL_PLANE = ["etcd-cp1", "kube-apiserver-cp1", "kube-controller-manager-cp1", "kube-scheduler-cp1"]


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, **kwargs).stdout


def make_networks():
    for bridge in ("node", "storage"):
        run("ip", "link", "add", bridge, "type", "bridge")
        run("ip", "link", "set", bridge, "up")
    run("ip", "addr", "add", f"{NETWORK}.1/24", "dev", "node")
    run("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", f"{NETWORK}.0/24", "!", "-o", "node", "-j", "MASQUERADE")


def tap(bridge, index):
    name = f"{bridge}{index}"
    run("ip", "tuntap", "add", name, "mode", "tap")
    run("ip", "link", "set", name, "master", bridge, "up")
    return name


class Cluster:
    """The cluster's CA, made here so the test can sign its own client
    certificate instead of fetching credentials from a node."""

    def __init__(self, work):
        self.work = work
        self.site = Site(work / "site.key")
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
        self.kubeconfig = work / "kubeconfig"
        self.kubeconfig.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "test",
            "clusters": [{"name": "test", "cluster": {"server": f"https://{NODES['cp1']}:6443",
                                                      "certificate-authority": str(ca)}}],
            "users": [{"name": "test", "user": {"client-certificate": str(work / "admin.crt"),
                                                "client-key": str(work / "admin.key")}}],
            "contexts": [{"name": "test", "context": {"cluster": "test", "user": "test"}}],
        }))

    def kubectl(self, *args, **kwargs):
        done = subprocess.run(["kubectl", "--request-timeout=60s", *args], text=True, capture_output=True,
                              env={**os.environ, "KUBECONFIG": str(self.kubeconfig)}, **kwargs)
        assert done.returncode == 0, f"kubectl {' '.join(args)}: {done.stderr.strip()[-600:]}"
        return done.stdout

    def apply(self, manifest):
        self.kubectl("apply", "--server-side", "-f", "-", input=manifest)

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
                 "bootstrapTokens": [{"token": "${CRUCIBLE_JOIN_TOKEN}", "ttl": "2h"}], "timeouts": timeouts},
                # CoreDNS is an add-on the seed installs, and Cilium
                # replaces kube-proxy.
                {"apiVersion": api, "kind": "ClusterConfiguration", "kubernetesVersion": KUBERNETES,
                 "controlPlaneEndpoint": f"{NODES[name]}:6443", "networking": {"podSubnet": POD_SUBNET},
                 "proxy": {"disabled": True}, "dns": {"disabled": True}},
                kubelet,
            ]
        else:
            documents = [
                {"apiVersion": api, "kind": "JoinConfiguration", "nodeRegistration": registration, "timeouts": timeouts,
                 "discovery": {"bootstrapToken": {"apiServerEndpoint": f"{NODES['cp1']}:6443", "token": "${CRUCIBLE_JOIN_TOKEN}",
                                                  "caCertHashes": [self.ca_hash]}}},
            ]
        return "\n---\n".join(json.dumps(d) for d in documents)  # JSON is YAML


class Node:
    def __init__(self, cluster, image, keys, index, name):
        self.name, self.address = name, NODES[name]
        self.work = cluster.work / name
        self.work.mkdir()
        config = self.work / "machine.json"
        mac = {"node": f"52:54:00:10:10:{index:02x}", "storage": f"52:54:00:10:20:{index:02x}"}
        nameservers = re.findall(r"^nameserver\s+([\d.]+)$", Path("/etc/resolv.conf").read_text(), re.M)
        config.touch(0o600)
        machine = machine_id(self.work / "tpm")
        cluster.server.accept(machine)
        config.write_text(cluster.site.sign(machine, 1, {
            "hostname": name,
            "network": {
                "interfaces": [
                    {"name": "node0", "mac": mac["node"], "addresses": [f"{self.address}/24"],
                     "gateway": f"{NETWORK}.1"},
                    # Only pods have addresses here.
                    {"name": "storage0", "mac": mac["storage"], "addresses": []},
                ],
                "nameservers": nameservers,
            },
            "kubeadm": {"action": "Init" if name == "cp1" else "Join", "config": cluster.kubeadm(name),
                        "ca": cluster.ca if name == "cp1" else None},
            "secrets": {"url": f"http://{NETWORK}.1:{cluster.server.port}", "key": cluster.server.public()},
        }))
        self.disk, self.variables = self.work / "disk", self.work / "vars"
        make_disk(image, "kernel.signed.efi", self.disk, 8192, config)
        firmware_variables(keys, self.variables)
        self.nic = []
        # The storage NIC comes first, so a node that went by the kernel's
        # order would get them the wrong way round.
        for bridge in ("storage", "node"):
            self.nic += ["-netdev", f"tap,id={bridge},ifname={tap(bridge, index)},script=no,downscript=no",
                         "-device", f"virtio-net-pci,netdev={bridge},mac={mac[bridge]}"]
        self.vm = None

    def start(self):
        (self.work / "qmp").unlink(missing_ok=True)
        memory = 2304 if self.name == "cp1" else 1536
        self.vm = VM(self.work, self.disk, self.variables, cpus=4 if self.name == "cp1" else 2, memory=memory,
                     nic=self.nic)

    def check(self):
        output = self.vm.output()
        assert not re.search(PANIC, output), f"{self.name} panicked"
        status = self.vm.process.poll()
        hint = " (killed: was Docker out of memory?)" if status == -9 else ""
        assert status is None, f"{self.name}'s VM stopped with status {status}{hint}"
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


class Checks:
    def __init__(self, cluster):
        self.cluster = cluster

    def nodes(self):
        """Every node is Ready, as itself. Returns their UIDs."""
        found = {n["metadata"]["name"]: n for n in self.cluster.get("/api/v1/nodes")["items"]}
        assert found.keys() == NODES.keys(), f"nodes are {list(found)}"
        for name, node in found.items():
            info = node["status"]["nodeInfo"]
            assert (info["kubeletVersion"], info["containerRuntimeVersion"]) == (KUBERNETES, RUNTIME), info
            addresses = {a["type"]: a["address"] for a in node["status"]["addresses"]}
            assert addresses["InternalIP"] == NODES[name], addresses
            ready = next(c for c in node["status"]["conditions"] if c["type"] == "Ready")
            assert ready["status"] == "True", f"{name}: {ready['message']}"
        return {name: node["metadata"]["uid"] for name, node in found.items()}

    def joined(self):
        found = [n["metadata"]["name"] for n in self.cluster.get("/api/v1/nodes")["items"]]
        assert set(found) == NODES.keys(), f"nodes are {found}"

    def renewed(self, since):
        """Every node's kubelet has reported since then, so what the API
        server says about its pods isn't from before."""
        for name in NODES:
            lease = self.cluster.get(f"/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/{name}")
            assert lease["spec"]["renewTime"] > since, f"{name}'s lease is from {lease['spec']['renewTime']}"

    def system(self):
        """Everything in kube-system is ready, and it's all there."""
        pods = self.cluster.get("/api/v1/namespaces/kube-system/pods")["items"]
        names = [p["metadata"]["name"] for p in pods]
        for name in CONTROL_PLANE:
            assert name in names, f"no {name}"
        for prefix in ("cilium-", "kube-multus-ds-", "whereabouts-", "coredns-"):
            assert any(n.startswith(prefix) for n in names), f"no {prefix}* pods"
        for p in pods:
            ready = [c["ready"] for c in p["status"].get("containerStatuses", [])]
            assert p["status"]["phase"] == "Succeeded" or ready and all(ready), f"{p['metadata']['name']} isn't ready"

    def certificates(self):
        """Each node's Hubble serves a certificate from a CA this cluster
        made itself. Returns that CA."""
        secret = self.cluster.get("/api/v1/namespaces/kube-system/secrets/cilium-ca")
        ca = base64.b64decode(secret["data"]["ca.crt"]).decode()
        tls = ssl.create_default_context(cadata=ca)
        for name, address in NODES.items():
            with socket.create_connection((address, 4244), timeout=15) as s:
                # It also wants a client certificate, but its own comes first.
                tls.wrap_socket(s, server_hostname=f"{name}.default.hubble-grpc.cilium.io").close()
        return ca

    def iptables(self):
        """Cilium stays Ready when the kernel refuses its iptables rules, and
        retries every ten seconds."""
        logs = self.cluster.kubectl("logs", "-n", "kube-system", "-l", "k8s-app=cilium", "-c", "cilium-agent",
                                    "--since=30s", "--tail=-1")
        failed = [l for l in logs.splitlines() if "iptables" in l and "level=error" in l]
        assert not failed, failed[-1][:600]

    def network(self):
        """Pods on every node reach each other over both interfaces. Returns
        the sandboxes' storage addresses by node."""
        pods = [p for p in self.cluster.get("/api/v1/namespaces/storage/pods")["items"]
                if not p["metadata"].get("deletionTimestamp")]
        assert {p["spec"]["nodeName"] for p in pods} == NODES.keys(), "not every node has its peer"
        storage, default = {}, {}
        for p in pods:
            assert all(c["ready"] for c in p["status"]["containerStatuses"]), f"{p['metadata']['name']} isn't ready"
            # Asked of the pod itself, because an annotation would outlive
            # the interface it describes.
            shown = self.exec(p, "ip", "-4", "-o", "addr", "show", "net1")
            address = re.search(r"inet ([\d.]+)/", shown)
            assert address and address[1].startswith(STORAGE), f"net1 on {p['metadata']['name']}: {shown!r}"
            storage[p["spec"]["nodeName"]], default[p["spec"]["nodeName"]] = address[1], p["status"]["podIP"]
        assert len(set(storage.values())) == len(pods), f"an address is used twice: {storage}"
        for p in pods:
            for node in NODES:
                for address in (storage[node], default[node]):
                    self.exec(p, "/agnhost", "connect", "--timeout=5s", f"{address}:8080")
            # A Service, by name: CoreDNS and Cilium's kube-proxy replacement.
            self.exec(p, "/agnhost", "connect", "--timeout=5s", "kubernetes.default.svc.cluster.local:443")
        return storage

    def exec(self, pod, *command):
        return self.cluster.kubectl("exec", "-n", "storage", pod["metadata"]["name"], "--", *command)

    def isolated(self):
        """Multus refuses a pod another namespace's network."""
        pod = self.cluster.get("/api/v1/namespaces/default/pods/outsider")
        assert pod["status"]["phase"] == "Pending", "a pod outside the namespace got the storage network"
        events = self.cluster.kubectl("get", "events", "-n", "default", "-o", "json",
                                      "--field-selector", "involvedObject.name=outsider")
        assert "namespace isolation" in events.lower(), "the outsider isn't held by namespaceIsolation (yet)"


def describe(cluster):
    """What the cluster says about itself, for a failure."""
    for args in (["get", "nodes,pods", "-A", "-o", "wide"],
                 ["get", "events", "-A", "--sort-by=.lastTimestamp", "-o",
                  "custom-columns=A:.involvedObject.name,R:.reason,M:.message"],
                 ["logs", "-n", "kube-system", "-l", "k8s-app=cilium", "--tail=30", "--prefix"],
                 ["logs", "-n", "kube-system", "-l", "app=multus", "--tail=30", "--prefix"],
                 ["logs", "-n", "kube-system", "-l", "app=whereabouts", "--tail=15", "--prefix"]):
        try:
            print(f"--- kubectl {' '.join(args)}", *cluster.kubectl(*args).splitlines()[-70:], sep="\n")
        except AssertionError as e:
            print(e)


def main():
    image, keys = Path(sys.argv[1]), Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as tmp:
        cluster = Cluster(Path(tmp))
        checks = Checks(cluster)
        make_networks()
        # It gives each node its join token once it has attested.
        cluster.server = CrucibleServer(image / "crucible", image, keys, cluster.site, "node", f"{NETWORK}.1")
        nodes = [Node(cluster, image, keys, i, name) for i, name in enumerate(NODES, 1)]
        start = time.monotonic()

        def step(message):
            print(f"PASS {message} ({time.monotonic() - start:.0f}s)", flush=True)

        try:
            for n in nodes:
                n.start()
            eventually("nodes join", checks.joined, nodes)
            for n in nodes:
                assert "crucible-agent: attested" in n.vm.output(), f"{n.name} joined without attesting"
                assert TOKEN not in n.vm.output(), f"the token is in {n.name}'s log"
            step("every node attested and joined")

            for addon in sorted((image / "addons").glob("*.yaml")):
                manifest = re.sub(r"\$\{(CRUCIBLE_\w+)\}", lambda m: ADDONS[m[1]], addon.read_text())
                eventually(f"apply {addon.name}", lambda m=manifest: cluster.apply(m), nodes)
            uids = eventually("nodes are Ready", checks.nodes, nodes)
            eventually("kube-system is ready", checks.system, nodes)
            step("the add-ons run and every node is Ready")
            eventually("Cilium's iptables rules apply", checks.iptables, nodes)
            step("the kernel takes Cilium's iptables rules")
            ca = eventually("Hubble has its certificates", checks.certificates, nodes)
            step("Hubble serves certificates this cluster made")

            storage = (Path(__file__).parent / "storage.yaml").read_text()
            eventually("apply storage.yaml", lambda: cluster.apply(storage), nodes)
            eventually("pods reach each other", checks.network, nodes)
            step("pods reach each other over Cilium and over macvlan")
            eventually("the storage network is isolated", checks.isolated, nodes)
            step("a pod in another namespace can't join the storage network")

            # All at once, so nothing on any node finds its CNI already there.
            for n in nodes:
                n.vm.ctrl_alt_delete()
            for n in nodes:
                n.vm.wait_down()
            step("every node shut down cleanly")
            rebooted = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
            for n in nodes:
                n.start()
            eventually("leases are renewed", lambda: checks.renewed(rebooted), nodes)
            assert eventually("nodes return", checks.nodes, nodes) == uids, "the nodes registered anew"
            eventually("kube-system returns", checks.system, nodes)
            for n in nodes:
                n.vm.wait(r"crucible-agent: node is up", timeout=MINUTES)
                assert "running kubeadm" not in n.vm.output(), f"{n.name} ran kubeadm again"
            eventually("pods reach each other again", checks.network, nodes)
            assert eventually("Hubble returns", checks.certificates, nodes) == ca, "Cilium's CA was made anew"
            step("the cluster came back after every node rebooted at once, with both networks")
        except AssertionError as e:
            print(f"FAIL: {e}")
            describe(cluster)
            print("--- crucible netboot ---", cluster.server.log.read_text()[-4000:], sep="\n")
            for n in nodes:
                # CRI-O logs its whole configuration each time it starts.
                lines = [l[:400] for l in n.vm.output().splitlines() if "CRI-O configuration" not in l] if n.vm else []
                print(f"--- {n.name} ---", *lines[-80:], sep="\n", flush=True)
            sys.exit(1)
        finally:
            for n in nodes:
                if n.vm:
                    n.vm.stop()
            cluster.server.stop()


if __name__ == "__main__":
    main()
