#!/usr/bin/env python3
"""Makes a cluster of four blank VMs, and checks that crucible node reaches
each node's agent, that it survives a reboot and the loss of any one of its
three control-plane nodes, that broken nodes are
repaired, that kubeadm's certificates are renewed, and that it's restored from
a snapshot after losing all three.

    cluster.py <image dir> <key dir> [servers | router] [outages] [repairs] [powers] [replacements] [renewals]
        [upgrades] [restores]

Without a part it runs them all but upgrades, one after the other, on one
cluster: restores last, as it leaves one control-plane node of three. The
site's DHCP and DNS are crucible's own, on a site server (servers, the
default), or a RouterOS router's (router).

Runs in the tools container (`make node-test-cluster`). Each VM has a NIC on
the node network, 10.10.0.0/24, which reaches the internet through the
container's NAT to pull images, and one on a storage network that goes
nowhere else. The first is installed as a seed host would do it. The cluster
then takes in the others itself: they announce themselves, and the test only
accepts them and signs their configs. Cilium, Multus, Whereabouts and CoreDNS are applied from
<image dir>/addons, as the seed would.
"""

import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
import urllib.request
from collections import Counter
from pathlib import Path

from cryptography.hazmat.primitives import serialization

import bmc
from attest import TOKEN, CrucibleServer
from install import INSTALLED, NO_PXE, REFUSED
from vm import KVM, PANIC, TIMEOUT, VM, Site, certify_tpm, firmware_variables

# What the cluster is made with. make node-test-upgrade starts it on the patch
# before, and upgrades it.
KUBERNETES = os.environ.get("CLUSTER_KUBERNETES", "v1.37.4")
RUNTIME = "cri-o://1.37.5"
NETWORK = "10.10.0"
MINUTES = 60 * (10 if KVM else 40)
NODES = {"cp1": f"{NETWORK}.11", "cp2": f"{NETWORK}.12", "cp3": f"{NETWORK}.13", "worker1": f"{NETWORK}.21"}
CONTROL_PLANES = [name for name in NODES if name.startswith("cp")]
# For upgrades, the nodes installed as nodes were before slot B: they're
# reinstalled with each release. A control-plane node's kubeadm then runs from
# the new root once it's back.
ONE_SLOT = ("cp3", "worker1")
# The proxy in each node's agent.
API = "127.0.0.1:7443"
MAC = {name: f"52:54:00:10:10:{i:02x}" for i, name in enumerate(NODES, 1)}
BOOT = f"{NETWORK}.2"  # crucible netboot's address, and the site server's
MACHINES = "/apis/crucible.hyperspike.io/v1alpha1/namespaces/default/machines"
POD_SUBNET = "10.244.0.0/16"
STORAGE = "192.168.200."  # the range in storage.yaml
# Ceph's side of the storage network, apart from storage.yaml's.
CEPH_CIDR = "192.168.210.0/24"
# Whether the nodes have a disk for Ceph, and the memory to run it: only for
# the ceph part.
CEPH = False
# A disk for the OS is bigger than one for Ceph, so the installer can tell
# them apart. Ceph won't take a disk under 5 GB.
DISK, CEPH_DISK = 8 << 30, 6 << 30
# For people, who know nothing of 127.0.0.1:7443. Only BGP leads there.
DOMAIN = "site.test"
ADDRESS, ADDRESS_NAME = "10.20.0.1", f"k8s.{DOMAIN}"
# Where Services of type LoadBalancer get their addresses.
SERVICES = "10.20.1.0/24"
# Addresses for machines nobody knows yet, until they're installed.
RANGE = (f"{NETWORK}.100", f"{NETWORK}.149")
# The crucible Cluster whose tags the router's entries carry, and whose
# snapshots of etcd are taken.
CLUSTER_NAME = "test"
# `crucible backup serve`, on the site server's address.
BACKUP_PORT = 8081
# SeaweedFS's S3 API, here, where the nodes reach it through their gateway.
S3 = f"http://{NETWORK}.1:8333"
NODES_ASN, ROUTER_ASN = 64512, 64513
ADDONS = {"CRUCIBLE_API_ADDRESS": ADDRESS, "CRUCIBLE_BGP_ASN": str(NODES_ASN),
          "CRUCIBLE_BGP_ROUTER": f"{NETWORK}.1", "CRUCIBLE_BGP_ROUTER_ASN": str(ROUTER_ASN),
          "CRUCIBLE_API_HOST": "127.0.0.1", "CRUCIBLE_API_PORT": "7443", "CRUCIBLE_DNS_SERVICE_IP": "10.96.0.10"}
CONTROL_PLANE = [f"{pod}-{name}" for name in CONTROL_PLANES
                 for pod in ("etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler")]


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], capture_output=True, **{"check": True, **kwargs}).stdout


def make_networks():
    """The node network, whose gateway is here, and the storage network. The
    site's DHCP and DNS are added to them."""
    for bridge in ("node", "storage"):
        run("ip", "link", "add", bridge, "type", "bridge")
        run("ip", "link", "set", bridge, "up")
    run("ip", "addr", "add", f"{NETWORK}.1/24", "dev", "node")
    run("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", f"{NETWORK}.0/24", "!", "-o", "node", "-j", "MASQUERADE")


def upstream():
    """The container's resolvers, which stand for the site's own."""
    return re.findall(r"^nameserver\s+([\d.]+)$", Path("/etc/resolv.conf").read_text(), re.M)


def resolve(server, name):
    """The addresses a DNS server gives for a name, over UDP."""
    question = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(struct.pack("!6H", 0x5e7e, 0x0100, 1, 0, 0, 0) + question, (server, 53))
        reply = s.recv(4096)
    found, at = [], 12 + len(question)
    for _ in range(struct.unpack("!H", reply[6:8])[0]):
        # A name is labels, then a 0 or a pointer to the rest.
        while reply[at] and reply[at] < 0xc0:
            at += reply[at] + 1
        at += 2 if reply[at] else 1
        kind, _, _, size = struct.unpack("!HHIH", reply[at:at + 10])
        if kind == 1:
            found.append(socket.inet_ntoa(reply[at + 10:at + 10 + size]))
        at += 10 + size
    return found


def names(server, nodes):
    """A DNS server has each node's name and the API server's, and other names
    from the site's resolvers."""
    for n in nodes:
        assert resolve(server, f"{n.name}.{DOMAIN}") == [n.address], f"{n.name}.{DOMAIN} on {server}"
    assert resolve(server, ADDRESS_NAME) == [ADDRESS], f"{ADDRESS_NAME} on {server}"
    assert resolve(server, "dl.k8s.io"), f"{server} doesn't forward other names"


class SiteServer:
    """A site server does the site's DHCP and DNS, with crucible's own:
    `crucible netboot --dhcp=serve`, and `crucible dns`. Both read the machine
    configs it serves, and there's no other DHCP server on the network."""

    def __init__(self, cluster, image):
        self.interface, self.boot, self.nameservers = "node", BOOT, [BOOT]
        self.machines = cluster.work / "machines"
        self.machines.mkdir()
        run("ip", "addr", "add", f"{BOOT}/24", "dev", "node")
        self.dhcp = ["--dhcp=serve", "--dhcp-range", "-".join(RANGE), "--dhcp-router", f"{NETWORK}.1",
                     "--dhcp-dns", BOOT, "--dhcp-domain", DOMAIN, "--dhcp-leases", cluster.work / "dhcp-leases.json"]
        self.log = cluster.work / "dns.log"
        self.dns = subprocess.Popen(
            [image / "crucible", "dns", "--listen", f"{BOOT}:53", "--machines", self.machines,
             "--site-key", cluster.site_key, "--domain", DOMAIN, "--api-name", ADDRESS_NAME.split(".")[0],
             "--api-address", ADDRESS, "--forward", ",".join(f"{a}:53" for a in upstream())],
            stderr=open(self.log, "wb"))
        for _ in range(100):
            if "serving DNS" in self.log.read_text():
                return
            assert self.dns.poll() is None, self.log.read_text()
            time.sleep(0.1)
        raise AssertionError("crucible dns didn't start")

    def served(self):
        """The servers take a new machine config at once."""

    def installed(self, node, server):
        """The machine had an address from the range while nobody knew it, and
        then its own."""
        log = server.log.read_text()
        given = re.findall(rf"msg=answered mac={node.mac['node']} request=\w+ reply=ACK address=([\d.]+)", log)
        first, last = (struct.unpack("!I", socket.inet_aton(a))[0] for a in RANGE)
        assert any(first <= struct.unpack("!I", socket.inet_aton(a))[0] <= last for a in given), \
            f"{node.name} had no address from the range, only {given}"
        assert given and given[-1] == node.address, f"{node.name} was given {given}"

    def check(self, program, cluster, nodes, step):
        eventually("the site server names the nodes", lambda: names(BOOT, nodes), nodes)
        step("crucible dns names each node and the API server, and forwards other names")

    def describe(self):
        print("--- crucible dns ---", self.log.read_text()[-3000:], sep="\n")

    def stop(self):
        self.dns.terminate()
        self.dns.wait()


class RouterOS:
    """MikroTik's Cloud Hosted Router does the site's DHCP and DNS. The boot
    server is on a subnet of its own, behind the gateway, so only the router
    answers DHCP, and machines boot from another subnet. Until the cluster runs,
    `crucible site routeros` writes the router's entries from the machine
    configs; then the cluster's NetworkDevice takes them over."""

    IMAGE = Path("/usr/local/share/routeros/chr.img")
    ADDRESS = f"{NETWORK}.3"
    REST = "127.0.0.1:18728"  # its first NIC's port 80, until it has an address of ours
    SERVER = "site"  # its DHCP server's name

    def __init__(self, cluster, image):
        self.cluster, self.program = cluster, image / "crucible"
        self.interface, self.boot, self.nameservers = "site", "10.11.0.2", [self.ADDRESS]
        self.dhcp = ["--dhcp=off"]
        self.machines = cluster.work / "machines"
        self.machines.mkdir()
        self.handed_over = False
        run("ip", "link", "add", "site", "type", "dummy")
        run("ip", "addr", "add", f"{self.boot}/24", "dev", "site")
        run("ip", "link", "set", "site", "up")
        disk, self.console = cluster.work / "routeros.img", cluster.work / "routeros.console"
        shutil.copy(self.IMAGE, disk)
        # Its first NIC is QEMU's own network, where it gets a resolver to
        # forward to, and the way in before it has an address on the node
        # network. Its second has no vnet_hdr, so the host finishes the UDP
        # checksums that the nodes' virtio NICs leave to it: RouterOS drops a
        # DHCP request without one.
        self.process = subprocess.Popen([
            "qemu-system-x86_64", "-nodefaults", "-display", "none", "-accel", "kvm" if KVM else "tcg",
            "-cpu", "host" if KVM else "max", "-m", "256", "-drive", f"if=virtio,format=raw,file={disk}",
            "-netdev", f"user,id=user,hostfwd=tcp:{self.REST}-:80", "-device", "virtio-net-pci,netdev=user",
            "-netdev", f"tap,id=node,ifname={tap('node', 0)},script=no,downscript=no,vnet_hdr=off",
            "-device", "virtio-net-pci,netdev=node", "-serial", f"file:{self.console}"])
        deadline = time.monotonic() + TIMEOUT
        while True:
            assert self.process.poll() is None, "the router's VM stopped"
            try:
                assert self.rest("GET", "/system/resource")["version"].startswith("7.")
                break
            except OSError:
                assert time.monotonic() < deadline, "the router's REST API never answered"
                time.sleep(1)
        self.password = secrets.token_hex(16)
        self.execute(textwrap.dedent(f"""
            /ip address add address={self.ADDRESS}/24 interface=ether2
            /ip pool add name={self.SERVER} ranges={'-'.join(RANGE)}
            /ip dhcp-server add name={self.SERVER} interface=ether2 address-pool={self.SERVER} lease-time=1h
            /ip dhcp-server network add address={NETWORK}.0/24 gateway={NETWORK}.1 dns-server={self.ADDRESS} domain={DOMAIN}
            /ip dns set allow-remote-requests=yes
            /user add name={CLUSTER_NAME} group=full password={self.password}
            /certificate add name=https common-name={self.ADDRESS} subject-alt-name=IP:{self.ADDRESS} days-valid=30
            /certificate sign https
            """))
        while (certificate := self.rest("GET", "/certificate?name=https")[0]).get("private-key") != "true":
            assert time.monotonic() < deadline, f"the router didn't sign its certificate: {certificate}"
            time.sleep(1)
        # The SHA-256 of its DER, which the NetworkDevice pins.
        self.fingerprint = certificate["fingerprint"]
        self.execute("/ip service set www-ssl certificate=https disabled=no")
        # Before any machine has a config: the boot options, so blank
        # machines can announce themselves.
        self.served()

    def rest(self, method, path, body=None, timeout=10):
        """The router's REST API, as its admin, who has no password yet."""
        request = urllib.request.Request(
            f"http://{self.REST}/rest{path}", method=method, data=json.dumps(body).encode() if body else None,
            headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(b"admin:").decode()})
        with urllib.request.urlopen(request, timeout=timeout) as r:
            return json.load(r)

    def execute(self, script):
        """Runs a script and waits for it. One that fails says so in what it
        returns."""
        said = self.rest("POST", "/execute", {"script": script, "as-string": ""}, timeout=300).get("ret", "")
        assert not re.search(r"failure|error", said), f"{said}\n--- script ---\n{script}"

    def served(self):
        """Writes the router's entries again from the machine configs, as a
        site does until its cluster runs."""
        if self.handed_over:
            return
        self.execute(run(self.program, "site", "routeros", "--machines", self.machines,
                         "--site-key", self.cluster.site_key, "--cluster", CLUSTER_NAME, "--server", self.SERVER,
                         "--boot-server", f"http://{self.boot}", "--domain", DOMAIN,
                         "--api-name", ADDRESS_NAME.split(".")[0], "--api-address", ADDRESS).decode())

    def installed(self, node, server):
        """The machine had its own address from the router. Once the cluster
        runs, a new machine has one only after it's a node."""
        if self.handed_over:
            return
        leases = [l for l in self.rest("GET", "/ip/dhcp-server/lease")
                  if l.get("mac-address", "").lower() == node.mac["node"]]
        assert [(l.get("status"), l.get("active-address"), l.get("dynamic")) for l in leases] == \
            [("bound", node.address, "false")], f"{node.name}'s leases on the router: {leases}"

    def check(self, program, cluster, nodes, step):
        eventually("the router names the nodes", lambda: names(self.ADDRESS, nodes), nodes)
        step("the router names each node and the API server, from what crucible site routeros wrote")

        cluster.apply(json.dumps({
            "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/basic-auth",
            "metadata": {"name": "router", "namespace": "default"},
            "stringData": {"username": CLUSTER_NAME, "password": self.password}}))
        cluster.apply(json.dumps({
            "apiVersion": "crucible.hyperspike.io/v1alpha1", "kind": "NetworkDevice",
            "metadata": {"name": "router", "namespace": "default"},
            "spec": {"platform": "RouterOS", "clusterRef": {"name": CLUSTER_NAME}, "mode": "Apply",
                     "address": f"https://{self.ADDRESS}", "credentialsSecretRef": {"name": "router"},
                     "certificateSHA256": self.fingerprint,
                     "dhcp": {"server": self.SERVER, "bootServer": f"http://{self.boot}"},
                     "dns": {"domain": DOMAIN, "apiName": ADDRESS_NAME.split(".")[0], "apiAddress": ADDRESS}}}))
        self.handed_over = True

        def applied():
            device = cluster.get("/apis/crucible.hyperspike.io/v1alpha1/namespaces/default/networkdevices/router")
            status = device.get("status", {})
            ready = [c for c in status.get("conditions", []) if c["type"] == "Ready"]
            assert ready and ready[0]["status"] == "True", status
            assert status.get("leases") == len(nodes) and status.get("version", "").startswith("7."), status

        operator = Operator(program, cluster, "Off")
        try:
            eventually("the NetworkDevice applies", applied, nodes)
            # It found what the script made, by the cluster's tags.
            changed = re.findall(r".*changed the network device.*", operator.log.read_text())
            assert not changed, "it changed what the script made:\n" + "\n".join(changed)
        except AssertionError:
            print("--- crucible-operator ---", operator.log.read_text()[-6000:], sep="\n")
            raise
        finally:
            operator.stop()
        names(self.ADDRESS, nodes)
        step("the cluster's NetworkDevice took the router's entries over, and changed none")

    def describe(self):
        print("--- the router ---", self.console.read_text(errors="replace")[-2000:], sep="\n")

    def stop(self):
        self.process.terminate()
        self.process.wait()


SITES = {"servers": SiteServer, "router": RouterOS}


def start_router(work):
    """The site's router. It takes one address from the nodes, and nothing
    else."""
    (work / "bird.conf").write_text(f"""
        router id {NETWORK}.1;
        protocol device {{ }}
        protocol kernel {{ ipv4 {{ import none; export all; }}; merge paths on; }}
        protocol bgp nodes {{
            local {NETWORK}.1 as {ROUTER_ASN};
            neighbor range {NETWORK}.0/24 as {NODES_ASN};
            direct;
            ipv4 {{ import where net = {ADDRESS}/32 || net ~ [ {SERVICES}{{32,32}} ]; export none; }};
        }}
        """)
    return subprocess.Popen(["bird", "-f", "-c", str(work / "bird.conf"), "-s", str(work / "bird.ctl")])


def tap(bridge, index):
    name = f"{bridge}{index}"
    run("ip", "tuntap", "add", name, "mode", "tap")
    run("ip", "link", "set", name, "master", bridge, "up")
    return name


class Cluster:
    """The cluster, and the key of its admin. Its CA is made by the first node,
    and only the other control-plane nodes get it."""

    def __init__(self, work):
        self.work = work
        self.site = Site(work / "site.key")
        self.site_key = work / "site.pub"
        self.site_key.write_bytes(serialization.load_der_public_key(self.site.public).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.key, self.kubeconfig = work / "admin.key", work / "kubeconfig"
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.key)
        self.admin = base64.b64encode(run("openssl", "pkey", "-in", self.key, "-pubout", "-outform", "DER")).decode()
        # Where the control-plane nodes send snapshots, if they do.
        self.backups = None

    def use(self, ca, admin):
        """Trusts a CA, and uses the certificate it made for the admin."""
        days = run("openssl", "x509", "-in", admin, "-noout", "-checkend", str(25 * 3600), check=False)
        assert b"will expire" in days, "the admin's certificate is good for more than a day"
        der = run("openssl", "x509", "-in", ca, "-noout", "-pubkey").decode()
        self.ca_hash = "sha256:" + hashlib.sha256(base64.b64decode("".join(der.splitlines()[1:-1]))).hexdigest()
        self.tls = ssl.create_default_context(cafile=str(ca))
        self.tls.load_cert_chain(admin, self.key)
        self.ca, self.certificate = ca, admin
        self.ask("cp1")

    def ask(self, name):
        """Uses one control-plane node's API server from here on."""
        self.server_of = NODES[name]
        self.kubeconfig.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "test",
            "clusters": [{"name": "test", "cluster": {"server": f"https://{self.server_of}:6443",
                                                      "certificate-authority": str(self.ca)}}],
            "users": [{"name": "test", "user": {"client-certificate": str(self.certificate), "client-key": str(self.key)}}],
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
        with urllib.request.urlopen(f"https://{self.server_of}:6443{path}", context=self.tls, timeout=15) as r:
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
                 "controlPlaneEndpoint": API,
                 "apiServer": {"certSANs": [ADDRESS, ADDRESS_NAME]}, "networking": {"podSubnet": POD_SUBNET},
                 "proxy": {"disabled": True}, "dns": {"disabled": True}},
                kubelet,
            ]
        else:
            documents = [
                {"apiVersion": api, "kind": "JoinConfiguration", "nodeRegistration": registration, "timeouts": timeouts,
                 "discovery": {"bootstrapToken": {"apiServerEndpoint": API, "token": "${CRUCIBLE_JOIN_TOKEN}",
                                                  "caCertHashes": [self.ca_hash]}}}
                | ({"controlPlane": {"localAPIEndpoint": {"advertiseAddress": NODES[name]}}}
                   if name in CONTROL_PLANES else {}),
            ]
        return "\n---\n".join(json.dumps(d) for d in documents)  # JSON is YAML


class Node:
    """A machine with an empty disk, a new TPM, and its name for a serial
    number."""

    def __init__(self, cluster, keys, index, name):
        self.cluster, self.keys, self.name, self.address = cluster, keys, name, NODES[name]
        self.work = cluster.work / name
        self.work.mkdir()
        self.mac = {"node": MAC[name], "storage": f"52:54:00:10:20:{index:02x}"}
        self.disk, self.variables = self.work / "disk", self.work / "vars"
        self.blank()
        # The storage NIC comes first, so a node that went by the kernel's
        # order would get them the wrong way round.
        self.taps = {bridge: tap(bridge, index) for bridge in ("storage", "node")}
        self.vm = None
        # The Machine's name, once it's announced itself.
        self.id = None
        # Whether its config restores the cluster from a snapshot.
        self.restores = False
        # Where its console's failures start to count: a bad release's are
        # expected.
        self.failures_from = 0
        # Whether its agent may reboot it, as an upgrade does to commit a slot
        # it only kexec'd into. QEMU exits instead.
        self.reboots = False
        # Whether the operator may reinstall it, as it upgrades a node with
        # one slot.
        self.reinstalls = False
        # What the installer said, the last time it ran.
        self.installer = ""

    def blank(self):
        """An empty disk, a new TPM and the firmware's first variables: a new
        machine, in this one's place."""
        shutil.rmtree(self.work / "tpm", ignore_errors=True)
        (self.work / "tpm").mkdir()
        self.disk.unlink(missing_ok=True)
        with open(self.disk, "wb") as f:
            # Ceph's image needs room on /var.
            f.truncate(2 * DISK if CEPH else DISK)
        self.ceph = self.work / "ceph"
        self.ceph.unlink(missing_ok=True)
        if CEPH:
            with open(self.ceph, "wb") as f:
                f.truncate(CEPH_DISK)
        self.variables.unlink(missing_ok=True)
        firmware_variables(self.keys, self.variables)

    def one_slot(self):
        """Lays its disk out as nodes were installed before slot B: slot A, and
        /var right after it, with nothing in them. The installer keeps that
        layout, and nothing converts it."""
        esp, root, verity, var = ("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "4f68bce3-e8cd-4db1-96e7-fbcaf984b709",
                                  "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5", "4d21b016-b534-45c2-a9fb-5c16e091fd2d")
        run("sgdisk", "--clear", "-n", "1:1M:+256M", "-t", f"1:{esp}", "-c", "1:crucible-esp",
            "-n", "2:0:+1024M", "-t", f"2:{root}", "-c", "2:crucible-root-a",
            "-n", "3:0:+16M", "-t", f"3:{verity}", "-c", "3:crucible-verity-a",
            "-n", "4:0:0", "-t", f"4:{var}", "-c", "4:crucible-var", self.disk)

    def config(self):
        server, network = self.cluster.server, self.cluster.network
        kubeadm = {"action": "Init" if self.name == "cp1" else "Join", "config": self.cluster.kubeadm(self.name),
                   "admin": self.cluster.admin if self.name == "cp1" else None,
                   "controlPlane": self.name in CONTROL_PLANES[1:]}
        if self.restores:
            kubeadm |= {"action": "Restore", "caCertHash": self.cluster.ca_hash}
        backups = self.cluster.backups
        return {
            "hostname": self.name,
            "network": {
                "interfaces": [
                    {"name": "node0", "mac": self.mac["node"], "addresses": [f"{self.address}/24"],
                     "gateway": f"{NETWORK}.1"},
                    # Only pods have addresses here.
                    {"name": "storage0", "mac": self.mac["storage"], "addresses": []},
                ],
                "nameservers": network.nameservers,
            },
            "kubeadm": kubeadm,
            # They learn of the others from the cluster.
            "apiServers": [f"{NODES['cp1']}:6443"],
            "wipe": self.name not in CONTROL_PLANES,
            "secrets": {"url": f"http://{network.boot}:{server.port}", "key": server.public()},
        } | ({"installDisk": {"minSize": 2 * DISK}} if CEPH else {}) | (
            {"recoveryKey": backups.recovery, "backupServers": backups.servers(network.boot)}
            if backups and self.name in CONTROL_PLANES else {})

    def start(self, network=False, installer=False):
        (self.work / "qmp").unlink(missing_ok=True)
        nic = ["-smbios", f"type=1,serial={self.name}", *NO_PXE]
        for bridge, name in self.taps.items():
            first = ",bootindex=1" if network and bridge == "node" else ""
            nic += ["-netdev", f"tap,id={bridge},ifname={name},script=no,downscript=no",
                    "-device", f"virtio-net-pci,netdev={bridge},mac={self.mac[bridge]}{first}"]
        # The installer keeps a whole release in memory.
        memory = 2304 if self.name in CONTROL_PLANES else 2048 if network or installer else 1536
        disks = [(self.ceph, f"ceph-{self.name}")] if CEPH else []
        if CEPH:
            memory = 3072
        self.vm = VM(self.work, self.disk, self.variables, cpus=4 if self.name == "cp1" else 2, memory=memory, nic=nic,
                     disks=disks)

    def announce(self):
        """Boots the installer, which has no config yet."""
        self.start(network=True)
        saw = self.vm.wait(REFUSED, INSTALLED, PANIC, timeout=MINUTES)
        output = self.vm.output()
        self.vm.stop()
        assert saw == REFUSED and "announced this machine to the site" in output, f"{self.name} didn't announce itself"

    def install(self, machine):
        self.cluster.server.serve(machine, self.cluster.site.sign(machine, 1, self.config()))
        self.cluster.network.served()
        self.start(network=True)
        self.installed()
        self.cluster.network.installed(self, self.cluster.server)

    def installed(self):
        """Waits for the installer, and starts what it installed."""
        saw = self.vm.wait(INSTALLED, REFUSED, PANIC, timeout=MINUTES)
        assert saw == INSTALLED, f"{self.name}: {re.findall(REFUSED, self.vm.output())}"
        # QEMU exits instead of rebooting.
        self.vm.wait(r"crucible-init: rebooting into the node")
        self.installer = self.vm.output()
        self.vm.process.wait(60)
        self.vm.stop()
        self.start()

    def revive(self):
        """Starts its VM again if the node shut itself down to reboot. Its
        console starts over, and so do the failures that count."""
        if self.vm.process.poll() == 0 and "crucible-init: going down" in self.vm.output():
            self.vm.stop()
            self.failures_from = 0
            self.start()

    def check(self):
        if self.reboots:
            self.revive()
        if self.reinstalls and self.vm.process.poll() == 0 and \
                "crucible-agent: rebooting: the operator ordered it, into the installer" in self.vm.output():
            # The firmware starts the installer it was told to, from the
            # network, and the boot server gives it the Machine's release's.
            self.vm.stop()
            self.start(installer=True)
            self.installed()
        output = self.vm.output()
        assert not re.search(PANIC, output), f"{self.name} panicked"
        status = self.vm.process.poll()
        hint = " (killed: was Docker out of memory?)" if status == -9 else ""
        assert status is None, f"{self.name}'s VM stopped with status {status}{hint}"
        # What keeps failing won't fix itself, and the deadline is far away.
        failures = Counter(re.findall(r"crucible-init: (\S+) exited: |crucible-agent: (bootstrap): ",
                                      output[self.failures_from:]))
        for names, count in failures.items():
            assert count < 8, f"{''.join(names)} failed {count} times on {self.name}"


def eventually(what, check, nodes, minutes=1):
    """Retries a check until it passes, for as long as every node runs, for
    up to minutes times MINUTES."""
    deadline = time.monotonic() + minutes * MINUTES
    while True:
        for n in nodes:
            n.check()
        try:
            return check()
        except (AssertionError, OSError, KeyError, ValueError) as e:
            if time.monotonic() > deadline:
                raise AssertionError(f"{what}: {e!r}") from e
        time.sleep(2)


class Operator:
    """crucible-operator, outside the cluster and in more of a hurry."""

    def __init__(self, program, cluster, mode, wait="5m"):
        self.log = cluster.work / f"operator-{mode}"
        self.process = subprocess.Popen(
            [program, f"--node-repair={mode}", "--node-repair-after=20s", "--node-repair-patience=5s", f"--node-repair-wait={wait}",
             "--health-probe-bind-address=127.0.0.1:18081"],
            stderr=open(self.log, "ab"), env={**os.environ, "KUBECONFIG": str(cluster.kubeconfig)})

    def stop(self):
        self.process.terminate()
        self.process.wait()


class Backups:
    """Where the control-plane nodes send snapshots of etcd: a site server's
    `crucible backup serve`, and a bucket in SeaweedFS. Their machine configs
    name the server and the site's recovery key, so both are made before any
    machine is installed."""

    BUCKET, PREFIX = "crucible-backups", f"{CLUSTER_NAME}/"
    # The operator's may only write. SeaweedFS can't tell writing from
    # deleting, so the test doesn't check that it can't delete.
    OPERATOR, ADMIN = ("operator", "operator-secret"), ("admin", "admin-secret")

    def __init__(self, cluster, image):
        self.cluster, self.program = cluster, image / "crucible"
        self.work = cluster.work / "backups"
        self.work.mkdir()
        self.recovery_key = self.work / "recovery.key"
        self.recovery = run(self.program, "recovery", "keygen", "--private-key-out", self.recovery_key).decode().strip()
        self.key = self.work / "server.key"
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.key)
        self.public = base64.b64encode(run("openssl", "pkey", "-in", self.key, "-pubout", "-outform", "DER")).decode()
        self.kept = self.work / "kept"
        self.kept.mkdir()  # crucible backup serve makes only each cluster's
        self.processes = []

    def servers(self, boot):
        """The machine configs' backupServers."""
        return [{"url": f"http://{boot}:{BACKUP_PORT}", "key": self.public}]

    def start(self, image, keys, control_planes):
        """Starts both. The server takes snapshots only from these machines."""
        clusters = self.work / "clusters"
        clusters.mkdir()
        (clusters / f"{CLUSTER_NAME}.json").write_bytes(run(
            self.program, "keyserver", "cluster-file", "--site-key", self.cluster.site_key,
            "--kernel-certificate", keys / "db.crt", "--kernel", image / "kernel.signed.efi",
            *[a for m in control_planes for a in ("--control-plane", m)]))
        self.log = self.work / "serve.log"
        self.processes.append(subprocess.Popen(
            [self.program, "backup", "serve", "--address", f"{self.cluster.network.boot}:{BACKUP_PORT}",
             "--key", self.key, "--clusters", clusters, "--dir", self.kept], stderr=open(self.log, "wb")))
        (self.work / "s3.json").write_text(json.dumps({"identities": [
            {"name": name, "credentials": [{"accessKey": name, "secretKey": secret}], "actions": actions}
            for (name, secret), actions in ((self.OPERATOR, ["Write"]), (self.ADMIN, ["Admin", "Read", "Write", "List"]))]}))
        (self.work / "s3").mkdir()
        self.s3_log = self.work / "s3.log"
        address = S3.removeprefix("http://").split(":")[0]
        self.processes.append(subprocess.Popen(
            ["weed", "server", f"-dir={self.work / 's3'}", f"-ip={address}", f"-ip.bind={address}",
             "-master.volumeSizeLimitMB=64", "-volume.max=4", "-s3", f"-s3.port={S3.rsplit(':', 1)[1]}",
             f"-s3.config={self.work / 's3.json'}"], stdout=open(self.s3_log, "wb"), stderr=subprocess.STDOUT))
        deadline = time.monotonic() + TIMEOUT
        while "keeping snapshots of etcd" not in self.log.read_text():
            assert all(p.poll() is None for p in self.processes), self.log.read_text() + self.s3_log.read_text()[-2000:]
            assert time.monotonic() < deadline, "crucible backup serve didn't start"
            time.sleep(0.5)
        # Its S3 API starts after the rest, and a bucket needs the rest.
        while "created bucket" not in subprocess.run(
                ["weed", "shell", f"-master={address}:9333"], input=f"s3.bucket.create -name {self.BUCKET}\n",
                capture_output=True, text=True).stdout:
            assert time.monotonic() < deadline, f"SeaweedFS has no bucket: {self.s3_log.read_text()[-2000:]}"
            time.sleep(1)

    def crucible(self, *args, check=True):
        """crucible, with the bucket's admin's credentials."""
        name, secret = self.ADMIN
        done = subprocess.run([str(a) for a in (self.program, *args)], capture_output=True, text=True,
                              env={**os.environ, "AWS_ACCESS_KEY_ID": name, "AWS_SECRET_ACCESS_KEY": secret})
        assert not check or done.returncode == 0, f"crucible {' '.join(map(str, args[:2]))}: {done.stderr[-600:]}"
        return done

    def describe(self):
        for name, log in (("crucible backup serve", self.work / "serve.log"), ("SeaweedFS", self.work / "s3.log")):
            if log.exists():
                print(f"--- {name} ---", log.read_text()[-3000:], sep="\n")

    def stop(self):
        for p in self.processes:
            p.terminate()
            p.wait()


def on_host(cluster, name, node, script):
    """Runs a script on a node as root, in a pod that sees the node's /var."""
    cluster.apply(json.dumps({
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "default"},
        "spec": {"nodeName": node, "hostPID": True, "restartPolicy": "Never", "tolerations": [{"operator": "Exists"}],
                 "volumes": [{"name": "var", "hostPath": {"path": "/var"}}],
                 "containers": [{
                     "name": "script", "image": "registry.k8s.io/e2e-test-images/agnhost:2.56",
                     "command": ["sh", "-ec", script], "securityContext": {"privileged": True},
                     "volumeMounts": [{"name": "var", "mountPath": "/host/var"}]}]}}))


def freeze_kubelet(cluster, name, node, first=""):
    """Stops kubelet where crucible-init doesn't notice, so the node isn't Ready
    and only a reboot helps."""
    on_host(cluster, name, node, first + """
    for p in /proc/[0-9]*; do
        if [ "$(cat $p/comm 2>/dev/null)" = kubelet ]; then kill -STOP ${p#/proc/}; fi
    done""")


def forget(cluster, nodes, *names):
    """Deletes pods of a node that's down. Its kubelet was stopped before it could
    say that they finished, so the next one may run them again: after a reinstall
    it surely does, as it has no record of their containers."""
    eventually("the pods that broke the node are gone", lambda: cluster.kubectl(
        "delete", "pod", "-n", "default", "--force", "--grace-period=0", "--ignore-not-found", *names), nodes)


def agents(program, cluster, nodes, step):
    """crucible node reaches every node's agent, with the node admin's
    certificate and nothing else, whether or not Kubernetes is asked."""
    ca, certificate = cluster.node_admin

    def node(*args, cert=certificate, key=cluster.key, check=True):
        done = subprocess.run([str(program), "node", "--ca", str(ca), "--cert", str(cert), "--key", str(key),
                               *map(str, args)], capture_output=True, text=True, timeout=300)
        assert not check or done.returncode == 0, f"crucible node {' '.join(map(str, args))}: {done.stderr[-600:]}"
        return done

    def every():
        out = node("-n", ",".join(NODES[n.name] for n in nodes), "status").stdout
        for n in nodes:
            assert re.search(rf"^{re.escape(NODES[n.name])}\s+{n.name}\s", out, re.M), out
        return out
    # The worker's certificate comes from a control-plane node, through a
    # CertificateSigningRequest.
    eventually("every node's agent answers", every, nodes)
    cps = "".join(n.vm.output() for n in nodes if n.name in CONTROL_PLANES)
    worker = next(n for n in nodes if n.name not in CONTROL_PLANES)
    assert f"signed the agent's certificate for {worker.name}" in cps, "no control-plane node signed the worker's"
    members = node("-n", NODES["cp1"], "etcd", "members").stdout
    for name in CONTROL_PLANES:
        assert re.search(rf"\s{name}\s", members), members
    assert "isn't a control-plane node" in node("-n", NODES[worker.name], "etcd", "members", check=False).stderr
    assert "crucible-agent:" in node("-n", NODES[worker.name], "logs", "kernel").stdout
    assert re.search(r"kubelet\s+running", node("-n", NODES["cp2"], "services").stdout)
    snapshot = cluster.work / "agent-snapshot.db"
    node("-n", NODES["cp1"], "etcd", "snapshot", "-o", snapshot)
    assert snapshot.stat().st_size > 1 << 16, f"the snapshot is {snapshot.stat().st_size} bytes"
    snapshot.unlink()
    debugging(node, cluster, worker)
    # The cluster's own admin isn't one of the agents'.
    refused = node("-n", NODES["cp1"], "status", cert=cluster.certificate, check=False)
    assert refused.returncode != 0, "the agent took the cluster CA's admin"
    step("crucible node reaches every node's agent: status, services, logs, etcd's members, a snapshot, "
         "files, a support bundle and a capture")

    node("-n", NODES[worker.name], "reboot")
    worker.vm.wait_down()
    said = worker.vm.output()  # the next boot's VM has its own
    assert "asked through the agent's API by CN=crucible-node-admin" in said, "it didn't say who asked"
    worker.start()
    worker.vm.wait(r"crucible-agent: node is up", timeout=MINUTES)
    eventually("the worker's agent answers again", every, nodes)
    step("a node rebooted when the node admin asked its agent to")

    # A viewer, from a control-plane node, reads and does nothing else.
    key, viewer = cluster.work / "viewer.key", cluster.work / "viewer.crt"
    key.unlink(missing_ok=True)
    node("-n", NODES["cp2"], "certificate", "--name", "viewer", "--role", "viewer", "--life", "2h",
         "--key", key, "-o", viewer)
    w = NODES[worker.name]
    assert re.search(rf"^{re.escape(w)}\s", node("-n", w, "status", cert=viewer, key=key).stdout, re.M)
    refused = node("-n", w, "reboot", cert=viewer, key=key, check=False)
    assert "isn't one of crucible:node-admins" in refused.stderr, refused.stderr
    refused = node("-n", NODES["cp1"], "etcd", "snapshot", "-o", cluster.work / "no.db", cert=viewer, key=key,
                   check=False)
    assert refused.returncode != 0, "a viewer took a snapshot"
    step("a viewer's certificate reads nodes' status and can't reboot them or take a snapshot")

    # Revoked on one control-plane node, and given to no other: the rest learn
    # of it through their Nodes.
    node("-n", NODES["cp2"], "revoke", viewer)

    def everywhere_revoked():
        for n in nodes:
            refused = node("-n", NODES[n.name], "status", cert=viewer, key=key, check=False)
            assert "is revoked" in refused.stderr, f"{n.name}: {refused.stderr or refused.stdout}"
    # Control-plane nodes hand it on every minute, and nodes look every 30 seconds.
    eventually("every node refuses the revoked certificate", everywhere_revoked, nodes, minutes=3)
    out = node("-n", ",".join(NODES[n.name] for n in nodes), "revocations").stdout
    assert all(re.search(rf"^{re.escape(NODES[n.name])}\s+\d+\s+1$", out, re.M) for n in nodes), out
    node("-n", w, "status")  # the admin's still works
    step("a certificate revoked on one control-plane node is refused by every node")


def debugging(node, cluster, worker):
    """What a node has instead of a shell: its files, a support bundle and a
    capture of its packets, through its agent."""
    address = NODES[worker.name]
    root = node("-n", address, "ls", "/").stdout
    for name in ("etc", "proc", "var"):
        assert re.search(rf"^d\S+\s+\d+\s+\S+ \S+\s+{name}$", root, re.M), root
    assert "crucible.verity=" in node("-n", address, "cat", "/proc/cmdline").stdout
    worker.vm.wait(r'crucible-agent: reading "/proc/cmdline", through the agent\'s API, '
                   r"for CN=crucible-node-admin", timeout=60)
    refused = node("-n", address, "cat", "/dev/kmsg", check=False)
    assert "isn't a regular file" in refused.stderr, refused.stderr

    bundle = cluster.work / "support.tar.gz"
    node("-n", address, "support", "-o", bundle)
    with tarfile.open(bundle, "r:gz") as tar:
        names = tar.getnames()
        for name in ("status.txt", "logs/kubelet.log", "logs/kernel.log", "files/proc/cmdline", "MANIFEST"):
            assert f"crucible-support/{name}" in names, names
        assert tar.extractfile("crucible-support/logs/kubelet.log").read(), "the bundle's kubelet log is empty"
        assert not [n for n in names if n.endswith(".key") or "/pki" in n], names
    bundle.unlink()

    capture = cluster.work / "capture.pcap"
    node("-n", address, "capture", "-i", "node0", "--duration", "5s", "-o", capture)
    pcap = capture.read_bytes()
    magic, major, minor, _, _, snaplen, linktype = struct.unpack("<IHHiIII", pcap[:24])
    assert (magic, major, minor, snaplen, linktype) == (0xa1b2c3d4, 2, 4, 65535, 1), pcap[:24]
    at, packets = 24, 0
    while at < len(pcap):
        _, micros, kept, length = struct.unpack("<IIII", pcap[at:at + 16])
        assert micros < 1_000_000 and kept <= length and at + 16 + kept <= len(pcap), f"a bad record at {at}"
        frame = pcap[at + 16:at + 16 + kept]
        # Its own calls are left out.
        assert not (len(frame) >= 38 and frame[12:14] == b"\x08\x00" and frame[23] == 6 and
                    7445 in struct.unpack(">HH", frame[14 + (frame[14] & 15) * 4:][:4])), "it captured its own API"
        at, packets = at + 16 + kept, packets + 1
    assert packets > 0, "a capture of 5 seconds on the node's network had no packets"
    capture.unlink()


def outages(program, cluster, checks, nodes, step):
    """Both networks work, and the cluster survives a reboot of every node at once
    and the loss of any one control-plane node."""
    uids = eventually("nodes are Ready", checks.nodes, nodes)
    eventually("Cilium's iptables rules apply", checks.iptables, nodes)
    step("the kernel takes Cilium's iptables rules")
    ca = eventually("Hubble has its certificates", checks.certificates, nodes)
    step("Hubble serves certificates this cluster made")

    eventually("the API server's address is announced", checks.address, nodes)
    step("the router sends the API server's address to every control-plane node")

    storage = (Path(__file__).parent / "storage.yaml").read_text()
    eventually("apply storage.yaml", lambda: cluster.apply(storage), nodes)
    eventually("pods reach each other", checks.network, nodes)
    step("pods reach each other over Cilium and over macvlan")
    eventually("the storage network is isolated", checks.isolated, nodes)
    step("a pod in another namespace can't join the storage network")

    gateway(program, cluster, checks, nodes, step)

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

    for lost in nodes[:len(CONTROL_PLANES)]:
        eventually("etcd is healthy everywhere", checks.members, nodes)
        rest = [n for n in nodes if n is not lost]
        cluster.ask(rest[0].name)
        lost.vm.stop()  # as a power cut would
        off = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        eventually("the API server takes writes", lambda n=lost: checks.write(n.name), rest)
        eventually("the address leads to the other control-plane nodes",
                   lambda up=[n for n in CONTROL_PLANES if n != lost.name]: checks.address(up), rest)
        # Each kubelet only knows its own node's proxy.
        eventually("the other nodes still report",
                   lambda since=off, up=[n.name for n in rest]: checks.renewed(since, up), rest)
        step(f"the API server, its address and the other nodes work without {lost.name}")
        if lost is nodes[0]:
            # The only one in its config.
            worker = nodes[-1]
            worker.vm.stop()
            off = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
            worker.start()
            eventually("the worker returns", lambda since=off: checks.renewed(since, [worker.name]), rest)
            step("a node starts without the one API server it was told of")
        back = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        lost.start()
        eventually(f"{lost.name} returns", lambda since=back: checks.renewed(since), nodes)
        cluster.ask(lost.name)
        eventually(f"{lost.name} has what it missed", lambda n=lost: checks.written(n.name), nodes)
        eventually("the address leads to it again", checks.address, nodes)
    step("each came back with what was written meanwhile")


def repairs(program, cluster, checks, nodes, step):
    """A node with a broken kubelet is rebooted, but not while too many are
    broken, or if the operator only observes. If that doesn't help for long, it's
    reinstalled, and keeps what's on the keep list. A worker whose config allows it
    is wiped if that doesn't help either."""
    *_, other, worker = nodes
    rest = [n for n in nodes if n is not worker]

    def health(node, reason):
        conditions = checks.machine(node.name)["status"].get("conditions", [])
        assert [c["reason"] for c in conditions] == [reason], conditions

    def ordered(node):
        return "crucible.hyperspike.io/reboot" in cluster.get(f"/api/v1/nodes/{node.name}")["metadata"]["annotations"]

    def broken(node):
        conditions = cluster.get(f"/api/v1/nodes/{node.name}")["status"]["conditions"]
        ready = next(c["status"] for c in conditions if c["type"] == "Ready")
        assert ready != "True", f"{node.name} is still Ready"

    cluster.ask(nodes[0].name)
    operator = Operator(program, cluster, "Observe")
    try:
        eventually("the nodes said which machines they're on", lambda: [health(n, "Ready") for n in nodes[1:]], nodes)
        step("the operator knows which machine each node is on")
        freeze_kubelet(cluster, "freeze-worker", worker.name)
        eventually("it's noticed", lambda: health(worker, "WouldReboot"), nodes)
        assert not ordered(worker), "it was told to reboot by an operator that only observes"
        step("an operator that only observes says what it would do")
        operator.stop()

        if len(nodes) > 3:
            freeze_kubelet(cluster, "freeze-other", other.name)
            # Before that only one is broken, and rebooting it would be right.
            eventually("the API server knows that it's broken", lambda: broken(other), nodes)
            operator = Operator(program, cluster, "Automatic")
            eventually("both are noticed", lambda: [health(n, "TooManyBroken") for n in (other, worker)], nodes)
            time.sleep(60)
            for n in (other, worker):
                health(n, "TooManyBroken")
                assert not ordered(n), f"{n.name} was told to reboot with two nodes broken"
                n.check()
            step("with two of four nodes broken, none is rebooted")
            other.vm.stop()
            forget(cluster, [n for n in nodes if n is not other], "freeze-other")
            other.start()
        else:
            operator = Operator(program, cluster, "Automatic")
        eventually("the node is told to reboot",
                   lambda: worker.vm.wait(r"crucible-agent: rebooting: the operator ordered it", timeout=1), rest)
        worker.vm.wait_down()
        # Its kubelet is frozen, but its agent answers: the order comes
        # through its API too, at once, as well as on its Node.
        assert "an order to reboot, through the agent's API, from CN=crucible-operator" in worker.vm.output(), \
            "the operator didn't order the reboot through the agent's API"
        worker.vm.stop()
        forget(cluster, rest, "freeze-worker")
        worker.start()
        eventually("it's Ready again", lambda: health(worker, "Ready"), nodes)
        assert checks.machine(worker.name)["status"]["repair"]["step"] == "Reboot"
        time.sleep(60)
        assert "the operator ordered it" not in worker.vm.output(), "it followed the same order twice"
        worker.check()
        step("a node with a broken kubelet was rebooted once, and is Ready")

        # A reboot can't help this one.
        freeze_kubelet(cluster, "spoil", worker.name, """
            mkdir -p /host/var/local/volume
            echo precious >/host/var/local/volume/data
            echo nonsense >/host/var/lib/kubelet/config.yaml""")
        eventually("the node is told to start the installer", lambda: worker.vm.wait(
            r"crucible-agent: rebooting: the operator ordered it, into the installer", timeout=1), rest)
        # It gets every image again, which takes a while without KVM.
        operator.stop()
        operator = Operator(program, cluster, "Automatic", wait="40m")
        worker.vm.wait_down()
        worker.vm.stop()
        # It would also write the volume again, and hide that it was lost.
        forget(cluster, rest, "spoil")
        # From its disk: the agent told the firmware what to start.
        worker.start(installer=True)
        worker.installed()
        eventually("it joined again", lambda: health(worker, "Ready"), nodes)
        output = worker.vm.output()
        for line in ("reset /var, so the node joins again", "kubeadm join is done"):
            assert line in output, f"{worker.name} never said {line!r}"
        repair = checks.machine(worker.name)["status"]["repair"]
        assert repair["step"] == "Reinstall", repair

        def succeeds(pod):
            phase = cluster.get(f"/api/v1/namespaces/default/pods/{pod}")["status"]["phase"]
            assert phase == "Succeeded", f"the pod {pod} is {phase}"
        on_host(cluster, "read", worker.name, "grep -x precious /host/var/local/volume/data")
        eventually("its volume is still there", lambda: succeeds("read"), nodes)
        step("a node with spoiled state was reinstalled, joined again, and kept its volume")

        # It breaks again within a day.
        operator.stop()
        operator = Operator(program, cluster, "Automatic", wait="2m")
        freeze_kubelet(cluster, "freeze-again", worker.name)
        eventually("the node is told to start the installer again", lambda: worker.vm.wait(
            r"crucible-agent: rebooting: the operator ordered it, into the installer", timeout=1), rest)
        operator.stop()
        operator = Operator(program, cluster, "Automatic", wait="40m")
        worker.vm.wait_down()
        worker.vm.stop()
        forget(cluster, rest, "freeze-again")
        worker.start(installer=True)
        worker.installed()
        eventually("it joined once more", lambda: health(worker, "Ready"), nodes)
        output = worker.vm.output()
        for line in ("made /var, encrypted with a new key in the TPM", "kubeadm join is done"):
            assert line in output, f"{worker.name} never said {line!r}"
        repair = checks.machine(worker.name)["status"]["repair"]
        assert repair["step"] == "Wipe", repair
        on_host(cluster, "gone", worker.name, "test ! -e /host/var/local/volume")
        eventually("its volume is gone", lambda: succeeds("gone"), nodes)
        step("a worker that reinstalling didn't help was wiped, and joined again")

        if len(nodes) > 3:
            machine = checks.machine(other.name)["metadata"]["name"]
            now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            cluster.kubectl("patch", "machines.crucible.hyperspike.io", machine, "--subresource=status", "--type=merge",
                            "-p", json.dumps({"status": {"repair": {"step": "Reinstall", "since": now}}}))
            other.vm.stop()
            other.start(network=True)
            other.installed()
            eventually("it returns", lambda: checks.renewed(now[:-1]), nodes)
            eventually("it's Ready", lambda: health(other, "Ready"), nodes)
            eventually("etcd is healthy everywhere", checks.members, nodes)
            output = other.vm.output()
            assert "kept what makes it a control-plane node" in output, f"{other.name} didn't reset its /var"
            assert "running kubeadm" not in output, f"{other.name} joined again"
            step("a control-plane node was reinstalled, and is still a member of etcd")
    except AssertionError:
        print("--- crucible-operator ---", operator.log.read_text()[-6000:], sep="\n")
        raise
    finally:
        operator.stop()


def powers(program, cluster, checks, nodes, step):
    """A node that's off is turned on by its BMC, and one that hangs is restarted
    by it, into the installer if that's the next step."""
    *rest, worker = nodes
    cluster.ask(nodes[0].name)
    machine = checks.machine(worker.name)["metadata"]["name"]

    def patch(spec):
        cluster.kubectl("patch", "machines.crucible.hyperspike.io", machine, "--type=merge", "-p",
                        json.dumps({"spec": spec}))

    def condition(kind, reason):
        conditions = {c["type"]: c for c in checks.machine(worker.name)["status"]["conditions"]}
        assert conditions[kind]["reason"] == reason, conditions[kind]

    def repaired(how):
        condition("Healthy", "Ready")
        repair = checks.machine(worker.name)["status"]["repair"]
        assert repair["step"] == how and "power" in repair, repair

    controller = bmc.BMC(worker, 18443)
    operator = Operator(program, cluster, "Automatic", wait="5m")
    try:
        username, password = bmc.LOGIN
        cluster.apply(json.dumps({
            "apiVersion": "v1", "kind": "Secret", "metadata": {"name": "bmc", "namespace": "default"},
            "type": "kubernetes.io/basic-auth", "stringData": {"username": username, "password": password}}))
        # Pausing it makes the operator forget what it did so far.
        patch({"paused": True, "bmc": {"address": controller.address, "credentialsSecretRef": {"name": "bmc"}}})
        eventually("the operator can use the BMC", lambda: condition("PowerControl", "Usable"), nodes)

        def forgotten():
            assert "repair" not in checks.machine(worker.name)["status"], "it still has a repair"
        eventually("the last repair is forgotten", forgotten, nodes)
        patch({"paused": None})
        eventually("the operator knows its node", lambda: condition("Healthy", "Ready"), nodes)

        controller.cut()
        bmc.wait_for(controller, ["On"], MINUTES)
        eventually("it's back", lambda: repaired("Reboot"), rest)
        step("a node that was off was turned on by its BMC, and is Ready")

        # Nothing in it runs any more, so it can't follow an order.
        worker.vm.command("stop")
        bmc.wait_for(controller, ["On", "ForceRestart, from the network"], MINUTES)
        operator.stop()
        operator = Operator(program, cluster, "Automatic", wait="40m")
        eventually("it's back", lambda: repaired("Reinstall"), rest)
        assert "reset /var, so the node joins again" in worker.vm.output(), "it wasn't reinstalled"
        assert len(controller.said) == 2, f"the BMC was told {controller.said}"
        step("a node that hung was reinstalled through its BMC, and is Ready")
    except AssertionError:
        print("--- crucible-operator ---", operator.log.read_text()[-6000:], f"the BMC was told {controller.said}", sep="\n")
        raise
    finally:
        operator.stop()
        controller.stop()


def replacements(program, cluster, checks, nodes, step):
    """A control-plane node that's lost for good is retired, which takes its etcd
    member and its node out of the cluster, and a new machine takes its place."""
    lost = nodes[len(CONTROL_PLANES) - 1]
    rest = [n for n in nodes if n is not lost]
    up = [n for n in CONTROL_PLANES if n != lost.name]
    cluster.ask(nodes[0].name)
    eventually("etcd is healthy everywhere", checks.members, nodes)
    old = checks.machine(lost.name)["metadata"]["name"]

    def health(machine, reason):
        conditions = cluster.get(f"{MACHINES}/{machine}")["status"].get("conditions", [])
        assert [c["reason"] for c in conditions if c["type"] == "Healthy"] == [reason], conditions

    def gone():
        names = [n["metadata"]["name"] for n in cluster.get("/api/v1/nodes")["items"]]
        assert lost.name not in names, f"nodes are {names}"

    # Retiring is a person's order, so an operator that only observes follows it.
    operator = Operator(program, cluster, "Observe")
    try:
        lost.vm.stop()  # its mainboard died
        cluster.kubectl("patch", "machines.crucible.hyperspike.io", old, "--type=merge",
                        "-p", json.dumps({"spec": {"retired": True}}))
        eventually("its node is removed", gone, rest)
        assert checks.member_names(up[0]) == sorted(up), "its etcd member is still there"
        eventually("the machine says so", lambda: health(old, "Retired"), rest)
        said = "".join(n.vm.output() for n in rest)
        assert f"removed the etcd member of {lost.name}, which is retired" in said, "no node removed it"
        eventually("etcd is healthy without it", lambda: checks.members(up), rest)
        step("a retired control-plane node's etcd member and node were removed")

        cluster.kubectl("delete", "machines.crucible.hyperspike.io", old)
        # Its config claims the MAC that the new machine has.
        cluster.server.withdraw(old)
        lost.blank()
        lost.announce()
        new = checks.machine(lost.name)["metadata"]["name"]
        assert new != old, "the new machine has the old one's TPM"
        cluster.kubectl("patch", "machines.crucible.hyperspike.io", new, "--type=merge",
                        "-p", json.dumps({"spec": {"accepted": True, "acceptWithoutCertificate": True}}))
        lost.install(new)
        eventually(f"{lost.name} joins", lambda: lost.vm.wait(r"crucible-agent: kubeadm join is done", timeout=1), nodes)
        assert "gave the cluster's keys to" in "".join(n.vm.output() for n in rest), "nobody gave it the keys"
        eventually("nodes are Ready", checks.nodes, nodes)
        eventually("etcd is healthy everywhere", checks.members, nodes)
        eventually("the new machine knows its node", lambda: health(new, "Ready"), nodes)
        step("a new machine took its place, and is a member of etcd")
    except AssertionError:
        print("--- crucible-operator ---", operator.log.read_text()[-6000:], sep="\n")
        raise
    finally:
        operator.stop()


def renewals(program, cluster, checks, nodes, step):
    """With renewBefore longer than a year, every control-plane node is due at
    once. While one is off, none renews. Once it's back, each renews kubeadm's
    certificates in turn, and the cluster takes writes throughout."""
    expire, renew = "crucible.hyperspike.io/certificates-expire", "crucible.hyperspike.io/renew-certificates"
    control_planes = nodes[:len(CONTROL_PLANES)]
    first, *_, off = control_planes
    rest = [n for n in nodes if n is not off]
    cluster.ask(first.name)

    def annotations(name):
        return cluster.get(f"/api/v1/nodes/{name}")["metadata"].get("annotations", {})

    def expiries():
        found = {n.name: json.loads(annotations(n.name)[expire]) for n in nodes}
        year = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 300 * 86400))
        for name, e in found.items():
            assert e["time"] > year, f"{name}'s earliest certificate, {e['file']}, runs out at {e['time']}"
        return found
    before = eventually("every node says when its certificates run out", expiries, nodes)
    step("every node says when its certificates run out")

    def ready(name, want):
        conditions = cluster.get(f"/api/v1/nodes/{name}")["status"]["conditions"]
        status = next(c["status"] for c in conditions if c["type"] == "Ready")
        assert (status == "True") == want, f"{name} is Ready: {status}"

    off.vm.stop()
    eventually(f"{off.name} isn't Ready", lambda: ready(off.name, False), rest)
    cluster.apply(json.dumps({
        "apiVersion": "crucible.hyperspike.io/v1alpha1", "kind": "Cluster",
        "metadata": {"name": CLUSTER_NAME, "namespace": "default"},
        "spec": {"role": "Hub", "version": KUBERNETES[1:].rsplit(".", 1)[0],
                 "selfManaged": {"certificates": {"renewBefore": "9000h"}}}}))
    operator = Operator(program, cluster, "Off")
    try:
        time.sleep(90)
        for n in rest:
            n.check()
            assert renew not in annotations(n.name), f"{n.name} was ordered to renew with {off.name} off"
        assert expiries() == before, "a node renewed with a control-plane node off"
        step(f"no control-plane node renews while {off.name} is off")

        # The cluster takes writes all the while, through whichever API
        # server answers: one restarting turns its clients away.
        cluster.apply(json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "data": {"n": "0"},
                                  "metadata": {"name": "renewing", "namespace": "default"}}))
        stop, failed, written = threading.Event(), [], [0]

        def write():
            while not stop.is_set():
                errors = []
                for name in CONTROL_PLANES:
                    request = urllib.request.Request(
                        f"https://{NODES[name]}:6443/api/v1/namespaces/default/configmaps/renewing", method="PATCH",
                        data=json.dumps({"data": {"n": str(written[0])}}).encode(),
                        headers={"Content-Type": "application/merge-patch+json"})
                    try:
                        with urllib.request.urlopen(request, context=cluster.tls, timeout=5):
                            written[0] += 1
                            break
                    except OSError as e:
                        errors.append(f"{name}: {e}")
                else:
                    failed.append((time.strftime("%H:%M:%S"), errors))
                time.sleep(1)
        writer = threading.Thread(target=write, daemon=True)
        writer.start()

        off.start()
        eventually(f"{off.name} is Ready again", lambda: ready(off.name, True), nodes)
        renewed = set()

        def one_more(count):
            ordered = [n.name for n in control_planes if renew in annotations(n.name)]
            assert len(ordered) <= 1, f"{ordered} were ordered to renew at once"
            now = expiries()
            renewed.update(n for n in CONTROL_PLANES if now[n]["time"] > before[n]["time"])
            assert len(renewed) >= count, f"only {sorted(renewed)} renewed"
        for count in range(1, len(control_planes) + 1):
            eventually(f"{count} control-plane nodes renew", lambda c=count: one_more(c), nodes)

        # A node's expiry moves once kubeadm has written its certificates,
        # before it has restarted the static pods with them: the last one may
        # still be at it, and the writes have to go on through that.
        def said(n):
            assert "renewed kubeadm's certificates" in n.vm.output(), f"{n.name} hasn't said it renewed"
        for n in control_planes:
            eventually(f"{n.name} says it renewed", lambda n=n: said(n), nodes)
        operator.stop()  # it would go on: they're all still within renewBefore
        stop.set()
        writer.join()
    except AssertionError:
        print("--- crucible-operator ---", operator.log.read_text()[-6000:], sep="\n")
        raise
    finally:
        operator.stop()
    assert not failed, f"no API server took a write at {failed[:3]}"
    assert written[0] > 60, f"only {written[0]} writes"
    step("each control-plane node renewed in turn, and the cluster took writes throughout")

    # Each API server serves its new certificate, so it was restarted.
    for n in control_planes:
        with socket.create_connection((n.address, 6443), timeout=5) as s:
            served = cluster.tls.wrap_socket(s, server_hostname=n.address).getpeercert()
        after = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.strptime(served["notAfter"], "%b %d %H:%M:%S %Y %Z"))
        assert after > before[n.name]["time"], f"{n.name}'s API server serves a certificate until {after}"
    # The last API server may still be restarting with its new certificate,
    # so an answer can take more than one try.
    def valid():
        path = f"/apis/crucible.hyperspike.io/v1alpha1/namespaces/default/clusters/{CLUSTER_NAME}"
        status = cluster.get(path)["status"]
        condition = next(c for c in status["conditions"] if c["type"] == "CertificatesValid")
        assert condition["status"] == "True", condition
    eventually("the Cluster says its certificates are valid", valid, nodes)
    eventually("kube-system is ready", checks.system, nodes)
    step("each API server serves its renewed certificate, and the Cluster says they're valid")


def restores(program, cluster, checks, nodes, step):
    """Snapshots of etcd go to a site server and to a bucket. Once every
    control-plane node is lost, a seed restores the cluster from one onto a new
    machine in the first one's place, and the worker comes back by itself."""
    backups, network = cluster.backups, cluster.network
    first, *_, worker = nodes
    lost = nodes[:len(CONTROL_PLANES)]
    cluster.ask(first.name)
    uids = eventually("nodes are Ready", checks.nodes, nodes)
    backups.start(program.parent, first.keys, [n.id for n in lost])
    name, secret = backups.OPERATOR
    pid = worker.vm.process.pid
    cluster.apply(json.dumps({
        "apiVersion": "v1", "kind": "Secret", "metadata": {"name": "backup-s3", "namespace": "default"},
        "stringData": {"accessKeyID": name, "secretAccessKey": secret}}))
    checks.write("before the snapshot")
    clusters = "/apis/crucible.hyperspike.io/v1alpha1/namespaces/default/clusters"
    cluster.apply(json.dumps({
        "apiVersion": "crucible.hyperspike.io/v1alpha1", "kind": "Cluster",
        "metadata": {"name": CLUSTER_NAME, "namespace": "default"},
        "spec": {"role": "Hub", "version": KUBERNETES[1:].rsplit(".", 1)[0], "selfManaged": {"backup": {
            "every": "1h",
            "targets": [{"s3": {"endpoint": S3, "bucket": backups.BUCKET, "prefix": backups.PREFIX,
                                "credentialsSecretRef": {"name": "backup-s3"}}},
                        {"siteServers": {}}]}}}}))

    def backed_up():
        status = cluster.get(f"{clusters}/{CLUSTER_NAME}").get("status", {})
        backup = status.get("backup", {})
        assert "latest" in backup, backup
        conditions = {c["type"]: c for c in status.get("conditions", [])}
        assert conditions["BackedUp"]["status"] == "True", conditions["BackedUp"]
        return backup["latest"]

    operator = Operator(program, cluster, "Off")
    try:
        latest = eventually("a snapshot reaches both targets", backed_up, nodes)
    except AssertionError:
        print("--- crucible-operator ---", operator.log.read_text()[-6000:], sep="\n")
        raise
    finally:
        operator.stop()
    s3 = f"s3://{backups.BUCKET}/{backups.PREFIX}{latest['id']}.backup"
    site = f"site:{network.boot}:{BACKUP_PORT}/{CLUSTER_NAME}/{latest['id']}.backup"
    assert sorted(latest["locations"]) == sorted([s3, site]), latest
    assert latest["node"] in CONTROL_PLANES, latest
    listed = {
        "bucket": backups.crucible("backup", "list", "--bucket", f"s3://{backups.BUCKET}/{backups.PREFIX}",
                                   "--endpoint", S3).stdout,
        "site server": backups.crucible("backup", "list", "--dir", backups.kept / CLUSTER_NAME).stdout,
    }
    for where, said in listed.items():
        rows = [l.split() for l in said.splitlines()[1:]]
        assert [(r[1], r[2], r[5]) for r in rows] == [(CLUSTER_NAME, latest["node"], cluster.ca_hash)], \
            f"the {where} has {said}"
    step("a control-plane node sent a snapshot of etcd to the bucket and to the site server")

    # What's written after the snapshot is lost with the cluster.
    checks.write("after the snapshot")
    for n in lost:
        n.vm.stop()  # as a power cut would
    step("every control-plane node is lost")

    seed_key = backups.work / "seed.key"
    seed = run(backups.program, "keygen", "--private-key-out", seed_key).decode().strip()
    another = backups.work / "another.key"
    run(backups.program, "recovery", "keygen", "--private-key-out", another)
    sealed = backups.work / "restore.backup"
    opened = backups.crucible("backup", "open", "--private-key", another, "--to", seed, "--out", sealed,
                              backups.kept / CLUSTER_NAME / f"{latest['id']}.backup", check=False)
    assert opened.returncode != 0 and not sealed.exists(), f"another recovery key opened it: {opened.stdout}"
    said = backups.crucible("backup", "open", "--private-key", backups.recovery_key, "--to", seed, "--out", sealed,
                            "--endpoint", S3, s3).stdout
    assert latest["id"] in said, said
    step("only the recovery key opens the snapshot, which it seals to the seed")

    # The seed is the site's boot server, as it was for the first machine,
    # with no cluster to ask.
    cluster.server.withdraw(first.id)  # its config claims the MAC the new machine has
    cluster.server.stop()
    cluster.server = CrucibleServer(program.parent / "crucible", program.parent, first.keys, cluster.site,
                                    network.interface, network.boot, 80, machines=network.machines, dhcp=network.dhcp,
                                    restore=["--restore", sealed, "--seed-key", seed_key])
    old, ca, up = first.id, cluster.ca_hash, [first, worker]
    first.blank()
    first.announce()
    found = re.search(r"a machine announced itself.* machine=(\w+) .*serial=cp1 ", cluster.server.log.read_text())
    assert found and found[1] != old, "the new machine didn't announce itself to the seed"
    first.id, first.restores = found[1], True
    cluster.server.accept(first.id)
    restored = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    first.install(first.id)
    first.vm.wait(r"crucible-agent: kubeadm init is done", PANIC, timeout=MINUTES)
    made = cluster.server.made(first.id)
    eventually("the seed has the admin's certificate", lambda: [f.read_bytes() for f in made], up)
    output = first.vm.output()
    for line in ("got the snapshot to restore the cluster from", f"restored etcd's data, as member {first.name}",
                 "kubeadm init is done"):
        assert line in output, f"{first.name} never said {line!r}"
    assert "sent the snapshot to restore from" in cluster.server.log.read_text(), "the seed never sent it"
    cluster.use(*[f.rename(cluster.work / f.name) for f in made])
    assert cluster.ca_hash == ca, "the restored cluster has another CA"
    step("a new machine attested to the seed, got the snapshot, and restored etcd from it")

    eventually("the API server has what was written before the snapshot",
               lambda: checks.written("before the snapshot"), up)
    revision = json.loads(checks.etcdctl(first.name, "endpoint", "status"))[0]["Status"]["header"]["revision"]
    assert revision > 1_000_000_000, f"etcd's revision is {revision}: it went back"
    assert checks.member_names(first.name) == [first.name], "etcd has other members"
    # The API server has just come up on the restored etcd, and may still
    # turn requests away (429) for a moment.
    eventually("the cluster's Machines are back", lambda: checks.machine(worker.name), up)
    step("the cluster has what it had at the snapshot, and etcd's revision jumped")

    def back():
        found = {n["metadata"]["name"]: n for n in cluster.get("/api/v1/nodes")["items"]}
        for n in up:
            ready = next(c for c in found[n.name]["status"]["conditions"] if c["type"] == "Ready")
            assert ready["status"] == "True", f"{n.name}: {ready['message']}"
            assert found[n.name]["metadata"]["uid"] == uids[n.name], f"{n.name} registered anew"
    eventually("the worker and the new node are Ready", back, up)
    eventually("the worker reports", lambda: checks.renewed(restored, [worker.name]), up)
    assert worker.vm.process.pid == pid, "the worker's VM was restarted"
    step("the worker came back by itself, without being touched")



def patiently(what, check, nodes):
    """eventually, for twice as long."""
    try:
        return eventually(what, check, nodes)
    except AssertionError:
        return eventually(what, check, nodes)


class Writes:
    """Writes to a ConfigMap every second, through whichever control-plane
    node's API server answers, until it's stopped. A second when none took it
    is a failure."""

    def __init__(self, cluster, name):
        self.cluster, self.name = cluster, name
        cluster.apply(json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "data": {"n": "0"},
                                  "metadata": {"name": name, "namespace": "default"}}))
        self.stopped, self.failed, self.written = threading.Event(), [], 0
        self.thread = threading.Thread(target=self.write, daemon=True)
        self.thread.start()

    def write(self):
        while not self.stopped.is_set():
            errors = []
            for name in CONTROL_PLANES:
                request = urllib.request.Request(
                    f"https://{NODES[name]}:6443/api/v1/namespaces/default/configmaps/{self.name}", method="PATCH",
                    data=json.dumps({"data": {"n": str(self.written)}}).encode(),
                    headers={"Content-Type": "application/merge-patch+json"})
                try:
                    with urllib.request.urlopen(request, context=self.cluster.tls, timeout=5):
                        self.written += 1
                        break
                except OSError as e:
                    errors.append(f"{name}: {e}")
            else:
                self.failed.append((time.strftime("%H:%M:%S"), errors))
            time.sleep(1)

    def stop(self):
        self.stopped.set()
        self.thread.join()
        assert not self.failed, f"no API server took a write at {self.failed[:3]}"
        assert self.written > 60, f"only {self.written} writes"


def upgrades(program, cluster, checks, nodes, step):
    """The cluster, made on the patch of Kubernetes before the image's, rolls
    forward to the image's release with kexec, one node at a time, while it
    takes writes. The node with one slot is reinstalled with it instead, and
    keeps its /var. A release whose kubelet never starts stops the rollout at
    the first node it reaches, and setting the good release again brings that
    node back. A release whose kernel panics stops it there too, and the node
    goes back to its old slot by itself."""
    global KUBERNETES
    image = program.parent
    releases = {name: json.loads((image / path / "release.json").read_text())
                for name, path in (("from", "."), ("next", "next"), ("broken", "broken"),
                                   ("broken-kernel", "broken-kernel"))}
    assert releases["from"]["kubernetes"] == KUBERNETES[1:], releases["from"]
    assert releases["next"]["kubernetes"] != releases["from"]["kubernetes"], "the releases have one Kubernetes"
    clusters = "/apis/crucible.hyperspike.io/v1alpha1/namespaces/default/clusters"
    cluster.ask(nodes[0].name)

    def report(name):
        node = cluster.get(f"/api/v1/nodes/{name}")
        raw = node["metadata"].get("annotations", {}).get("crucible.hyperspike.io/release")
        assert raw, f"{name} doesn't say which release it runs"
        return json.loads(raw), node

    def on(release, names=tuple(NODES), slot=None):
        """The nodes run the release, from this slot if they have two."""
        for name in names:
            said, node = report(name)
            assert (said["kernel"], said["root"]) == (release["kernel"], release["root"]), f"{name} runs {said}"
            slots = 1 if name in ONE_SLOT else 2
            want = "a" if slots == 1 else slot
            assert want is None or said["slot"] == want, f"{name} runs from slot {said['slot']}"
            assert said["slots"] == slots and said["efi"], f"{name} has the wrong slots: {said}"
            ready = next(c for c in node["status"]["conditions"] if c["type"] == "Ready")
            assert ready["status"] == "True", f"{name}: {ready['message']}"
            assert node["status"]["nodeInfo"]["kubeletVersion"] == f"v{release['kubernetes']}", node["status"]["nodeInfo"]

    def roll(release, deadline):
        cluster.apply(json.dumps({
            "apiVersion": "crucible.hyperspike.io/v1alpha1", "kind": "Cluster",
            "metadata": {"name": CLUSTER_NAME, "namespace": "default"},
            "spec": {"role": "Hub", "version": release["kubernetes"].rsplit(".", 1)[0], "selfManaged": {
                "release": {k: release[k] for k in ("version", "kubernetes", "blocks", "root", "kernel")},
                "upgrade": {"method": "Kexec", "nodeDeadline": deadline}}}}))

    def upgraded(reason):
        status = cluster.get(f"{clusters}/{CLUSTER_NAME}").get("status", {})
        found = [c for c in status.get("conditions", []) if c["type"] == "Upgraded"]
        assert found and found[0]["reason"] == reason, found or status
        return found[0]

    by_name = {n.name: n for n in nodes}

    def one_at_a_time(release, done):
        """Counts the nodes on the release, and checks that no two are being
        upgraded at once, and that a control-plane node had the new
        version's images before it was cordoned."""
        cordoned = [n["metadata"]["name"] for n in cluster.get("/api/v1/nodes")["items"]
                    if n["spec"].get("unschedulable")]
        assert len(cordoned) <= 1, f"{cordoned} are cordoned at once"
        version = f"v{release['kubernetes']}"
        for name in set(cordoned) & set(CONTROL_PLANES):
            pulled = re.search(rf"crucible-agent: pulled the images of Kubernetes {version}: (.*)",
                               by_name[name].vm.output())
            assert pulled, f"{name} was cordoned before it pulled the images of {version}"
            assert f"/kube-apiserver:{version}" in pulled[1], f"{name} pulled only {pulled[1]}"
        for name in NODES:
            try:
                on(release, [name])
                done.add(name)
            except AssertionError:
                pass
        return done

    eventually("every node says it runs the first release from slot A",
               lambda: on(releases["from"], slot="a"), nodes)
    one_slot = [by_name[name] for name in ONE_SLOT]

    def succeeds(pod):
        phase = cluster.get(f"/api/v1/namespaces/default/pods/{pod}")["status"]["phase"]
        assert phase == "Succeeded", f"the pod {pod} is {phase}"
    for n in one_slot:
        on_host(cluster, f"upgrade-mark-{n.name}", n.name,
                "mkdir -p /host/var/local && echo kept >/host/var/local/upgrade")
        eventually(f"{n.name} has something on its /var", lambda n=n: succeeds(f"upgrade-mark-{n.name}"), nodes)
        cluster.kubectl("delete", "pod", "-n", "default", f"upgrade-mark-{n.name}")
        n.reinstalls = True
    operator = Operator(program, cluster, "Off")
    try:
        roll(releases["from"], "25m")
        eventually("the Cluster says it's up to date", lambda: upgraded("UpToDate"), nodes)
        step("every node runs the first release from slot A, and the Cluster says it's up to date")

        writes = Writes(cluster, "upgrading")
        roll(releases["next"], "25m")
        done = set()

        def at_least(count):
            assert len(one_at_a_time(releases["next"], done)) >= count, f"only {sorted(done)} run it"
        for count in range(1, len(NODES) + 1):
            # Each takes a while: kubeadm pulls the control plane's images.
            patiently(f"{count} nodes run the new release", lambda c=count: at_least(c), nodes)
        writes.stop()
        KUBERNETES = f"v{releases['next']['kubernetes']}"
        on(releases["next"], slot="b")
        eventually("the Cluster says it's up to date", lambda: upgraded("UpToDate"), nodes)
        eventually("nodes are Ready", checks.nodes, nodes)
        eventually("kube-system is ready", checks.system, nodes)
        said = "".join(n.vm.output() for n in nodes if n not in one_slot)
        for line in ("kubeadm from slot b is done", "kexec into slot b",
                     "an order to upgrade, through the agent's API, from CN=crucible-operator"):
            assert said.count(line) >= len(NODES) - len(ONE_SLOT), f"not every node with two slots said {line!r}"
        step("every node with two slots took the new release in slot B with kexec, one at a time, the "
             "control-plane nodes with its images pulled before they were cordoned, and the cluster took writes")
        for n in one_slot:
            assert ", keeping its /var" in n.installer, f"{n.name} wasn't reinstalled over its node"
            assert "kubeadm upgraded the reinstalled node" in n.vm.output(), f"{n.name} didn't run kubeadm"
            on_host(cluster, f"upgrade-kept-{n.name}", n.name, "grep -x kept /host/var/local/upgrade")
            eventually(f"{n.name} still has it", lambda n=n: succeeds(f"upgrade-kept-{n.name}"), nodes)
            cluster.kubectl("delete", "pod", "-n", "default", f"upgrade-kept-{n.name}")
        # kubeadm, not the installer, moves the control plane's static pods.
        for name in (n for n in ONE_SLOT if n in CONTROL_PLANES):
            for component in ("kube-apiserver", "kube-controller-manager", "kube-scheduler"):
                pod = cluster.get(f"/api/v1/namespaces/kube-system/pods/{component}-{name}")
                image = pod["spec"]["containers"][0]["image"]
                assert image.endswith(f":{KUBERNETES}"), f"{component}-{name} runs {image}"
        step(f"{' and '.join(ONE_SLOT)}, with one slot, were reinstalled with the new release, kept their /var, "
             "and ran its kubeadm once they were back")

        # The first node, by name, is the one it reaches. Its kubelet keeps
        # exiting, as it should, and its API server with it: the test and the
        # operator ask another's.
        first, *rest = nodes
        cluster.ask(rest[0].name)
        operator.stop()
        operator = Operator(program, cluster, "Off")
        # A node reboots to commit slot B before it writes slot A.
        for n in nodes:
            n.reboots = True
        roll(releases["broken"], "8m")

        def stopped():
            first.revive()
            return upgraded("NodeFailed")
        failed = patiently("the rollout stops", stopped, rest)
        stuck = [name for name in NODES if name in failed["message"]]
        assert stuck == [first.name], failed
        others = [name for name in NODES if name != stuck[0]]
        time.sleep(60)
        on(releases["next"], others, slot="b")
        upgraded("NodeFailed")
        assert "kubelet exited" in first.vm.output()[first.failures_from:], f"{first.name}'s kubelet ran"
        step(f"a release whose kubelet doesn't start stopped the rollout at {stuck[0]}, and no other node changed")

        roll(releases["next"], "25m")

        def back():
            first.revive()
            on(releases["next"], stuck)
        eventually(f"{stuck[0]} runs the good release again", back, rest)
        first.failures_from = len(first.vm.output())
        eventually("the Cluster says it's up to date", lambda: upgraded("UpToDate"), nodes)
        on(releases["next"])
        step(f"setting the good release again brought {stuck[0]} back")

        # Its kernel panics, and the panic resets the machine: QEMU exits, and
        # the test starts it again. After the kexec, BootNext still names the
        # new slot, so the firmware starts it once more; then BootOrder starts
        # the committed one.
        roll(releases["broken-kernel"], "15m")
        boots = []

        def fell_back():
            if first.vm.process.poll() is not None:
                output = first.vm.output()
                assert re.search(PANIC, output), f"{first.name}'s VM stopped, but not with a panic"
                boots.append(output)
                assert len(boots) <= 2, f"{first.name} panicked {len(boots)} times: it didn't go back"
                first.vm.stop()
                first.failures_from = 0
                first.start()
            return upgraded("NodeFailed")
        failed = patiently("the rollout stops", fell_back, rest)
        assert [name for name in NODES if name in failed["message"]] == [first.name], failed
        assert "came back on slot b" in failed["message"], failed
        assert len(boots) == 2, f"{first.name} started the bad kernel {len(boots)} times"
        assert "kexec into slot a" in boots[0], f"{first.name} didn't kexec into the bad kernel"
        for i, output in enumerate(boots):
            assert "rdinit=/test-broken-kernel" in output, f"boot {i + 1} wasn't of the bad kernel"
        assert "crucible-agent:" not in boots[1], "the firmware started the bad kernel's userspace"
        eventually(f"{first.name} runs the good release again", lambda: on(releases["next"], [first.name], slot="b"),
                   nodes)
        on(releases["next"], slot="b")
        upgraded("NodeFailed")
        step(f"a release whose kernel panics stopped the rollout at {first.name}, which went back to slot B "
             "by itself after the firmware tried the new slot once more")

        roll(releases["next"], "25m")

        def done():
            upgraded("UpToDate")
            assert not cluster.get(f"/api/v1/nodes/{first.name}")["spec"].get("unschedulable"), \
                f"{first.name} is still cordoned"
        eventually(f"the Cluster says it's up to date, and {first.name} is uncordoned", done, nodes)
        step(f"setting the good release again uncordoned {first.name}")
    except AssertionError:
        print("--- crucible-operator ---", operator.log.read_text()[-6000:], sep="\n")
        raise
    finally:
        operator.stop()
        cluster.ask(nodes[0].name)


# What to do to the cluster once it's made. None needs another, and restores
# leaves only one control-plane node.
def gateway(program, cluster, checks, nodes, step):
    """A Gateway of Cilium's class gets an address from the Cluster's
    loadBalancer, which the control-plane nodes announce over BGP, and the
    site reaches the pod behind it there."""
    cluster.apply(json.dumps({
        "apiVersion": "crucible.hyperspike.io/v1alpha1", "kind": "Cluster",
        "metadata": {"name": CLUSTER_NAME, "namespace": "default"},
        "spec": {"role": "Hub", "version": KUBERNETES[1:].rsplit(".", 1)[0],
                 "selfManaged": {"loadBalancer": {"addresses": [SERVICES]}}}}))
    operator = Operator(program, cluster, "Off")
    try:
        cluster.apply((Path(__file__).parent / "gateway.yaml").read_text())

        def reached():
            status = cluster.get("/apis/gateway.networking.k8s.io/v1/namespaces/gateway/gateways/site")["status"]
            addresses = [a["value"] for a in status.get("addresses", [])]
            assert len(addresses) == 1, f"the Gateway has addresses {addresses}: {status.get('conditions')}"
            address = ipaddress.ip_address(addresses[0])
            network = ipaddress.ip_network(SERVICES)
            assert address in network and address not in (network.network_address, network.broadcast_address), \
                f"the Gateway's address is {address}"
            routes = set(re.findall(r"via ([\d.]+)", run("ip", "route", "show", str(address)).decode()))
            assert routes and routes <= {NODES[n] for n in CONTROL_PLANES}, f"{address} leads to {routes}"
            with urllib.request.urlopen(f"http://{address}/hostname", timeout=5) as r:
                said = r.read().decode()
            assert said.startswith("echo-"), f"the Gateway's pod said {said!r}"
            return address

        address = eventually("the site reaches the pod through the Gateway", reached, nodes)
        step(f"a Gateway got {address} from the Cluster's loadBalancer, announced over BGP, and the site reaches it")
    finally:
        operator.stop()
        cluster.kubectl("delete", "namespace", "gateway", "--wait=false")


WHEN = "# crucible.hyperspike.io/when:"
CEPH_VOLUMES = {"block": ("ceph-block", "ReadWriteOnce"), "shared": ("ceph-filesystem", "ReadWriteMany")}


def ceph(program, cluster, checks, nodes, step):
    """The operator makes a Ceph cluster on the nodes' storage disks, which
    replicates over the storage network. A pod writes to a block volume and a
    shared one, and both stay readable and writable when a node with a monitor
    and an OSD is lost."""
    worker = nodes[-1]
    # cp1 was installed before there was a cluster to record its Machine in,
    # so only the others have Machines to name their disks: three, one for
    # each copy.
    disks = nodes[1:]
    eventually("nodes are Ready", checks.nodes, nodes)
    for n in disks:
        cluster.kubectl("patch", "machine", n.id, "--type=merge", "-p",
                        json.dumps({"spec": {"storageDisks": [f"/dev/disk/by-id/virtio-ceph-{n.name}"]}}))
    cluster.apply(json.dumps({
        "apiVersion": "crucible.hyperspike.io/v1alpha1", "kind": "Cluster",
        "metadata": {"name": CLUSTER_NAME, "namespace": "default"},
        "spec": {"role": "Hub", "version": KUBERNETES[1:].rsplit(".", 1)[0],
                 "selfManaged": {"storageNetwork": {"cluster": {"podCIDR": CEPH_CIDR}}, "rook": {}}}}))
    rook = [a for a in sorted((program.parent / "addons").glob("*.yaml")) if a.read_text().startswith(f"{WHEN} rook")]
    assert len(rook) == 1, f"the add-ons for rook are {rook}"
    operator = Operator(program, cluster, "Off")
    try:
        eventually("apply Rook", lambda: cluster.apply(rook[0].read_text()), nodes)
        eventually("the operator makes a CephCluster", lambda: cluster.kubectl(
            "get", "-n", "rook-ceph", "cephcluster/rook-ceph", "cephfilesystem/shared"), nodes)
        # Its resources are for real machines: these have a few GB each.
        small = lambda request, limit: {"requests": {"cpu": "100m", "memory": request}, "limits": {"memory": limit}}
        cluster.kubectl("patch", "-n", "rook-ceph", "cephcluster/rook-ceph", "--type=merge", "-p", json.dumps(
            {"spec": {"resources": {"osd": small("512Mi", "1536Mi"), "mon": small("256Mi", "1Gi"),
                                    "mgr": small("256Mi", "1Gi")}}}))
        cluster.kubectl("patch", "-n", "rook-ceph", "cephfilesystem/shared", "--type=merge", "-p", json.dumps(
            {"spec": {"metadataServer": {"resources": small("128Mi", "512Mi")}}}))
        step("the operator made a CephCluster on the Machines' storage disks once Rook was installed")

        def healthy():
            c = json.loads(cluster.kubectl("get", "-n", "rook-ceph", "cephcluster/rook-ceph", "-o", "json"))
            status = c.get("status", {})
            assert status.get("phase") == "Ready", status.get("message", status)
            assert status.get("ceph", {}).get("health") in ("HEALTH_OK", "HEALTH_WARN"), status.get("ceph")
            for kind in ("cephblockpool/block", "cephfilesystem/shared"):
                phase = cluster.kubectl("get", "-n", "rook-ceph", kind, "-o", "jsonpath={.status.phase}")
                assert phase == "Ready", f"{kind} is {phase!r}"
            osds = ceph_pods(cluster, "rook-ceph-osd")
            on = {p["spec"]["nodeName"] for p in osds}
            assert on == {n.name for n in disks}, f"OSDs on {sorted(on)}"
            return osds

        # Every node pulls Rook's image and Ceph's, of 1.6 GB each.
        osds = eventually("Ceph is up, with an OSD on each storage disk", healthy, nodes, minutes=3)
        for p in osds + ceph_pods(cluster, "rook-ceph-mon"):
            networks = json.loads(p["metadata"]["annotations"].get("k8s.v1.cni.cncf.io/network-status", "[]"))
            if p["metadata"]["labels"]["app"] == "rook-ceph-mon":
                # Monitors are on the pod network only: clients reach them there.
                assert len(networks) <= 1, f"{p['metadata']['name']} is on {networks}"
                continue
            on = [n for n in networks if n.get("interface") == "net1"]
            assert on and ipaddress.ip_address(on[0]["ips"][0]) in ipaddress.ip_network(CEPH_CIDR), \
                f"{p['metadata']['name']} isn't on the storage network: {networks}"
        step("Ceph is up, with an OSD on each Machine's storage disk, each OSD on the storage network")

        cluster.apply(ceph_writer(worker.name))
        eventually("the volumes are bound and mounted", lambda: ceph_write(cluster, "before"), nodes)
        step("a pod writes to a block volume and a shared one")

        mons = {p["spec"]["nodeName"] for p in ceph_pods(cluster, "rook-ceph-mon")}
        # Not cp1, which the test reaches the API server through.
        lost = next(n for n in disks if n.name in mons and n is not worker)
        rest = [n for n in nodes if n is not lost]
        lost.vm.stop()

        def ready(want):
            conditions = cluster.get(f"/api/v1/nodes/{lost.name}")["status"]["conditions"]
            status = next(c["status"] for c in conditions if c["type"] == "Ready")
            assert (status == "True") == want, f"{lost.name} is Ready: {status}"

        eventually(f"{lost.name} isn't Ready", lambda: ready(False), rest)
        eventually("the volumes take writes", lambda: ceph_write(cluster, "after"), rest)
        for volume in CEPH_VOLUMES:
            read = cluster.kubectl("exec", "ceph-writer", "--", "cat", f"/{volume}/before", f"/{volume}/after")
            assert read.split() == [f"{volume}-before", f"{volume}-after"], f"{volume} has {read!r}"
        step(f"with {lost.name}, a monitor and an OSD lost, both volumes are readable and writable")

        restarted = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        lost.start()
        eventually(f"{lost.name} is Ready", lambda: ready(True), nodes)

        def back():
            osd, = [p for p in healthy() if p["spec"]["nodeName"] == lost.name]
            container = osd["status"]["containerStatuses"][0]
            started = container["state"].get("running", {}).get("startedAt", "")
            # Timestamps of one format compare as strings.
            assert container["ready"] and started >= restarted, \
                f"{lost.name}'s OSD started at {started!r}, ready: {container['ready']}"

        eventually("Ceph is whole again", back, nodes)
        step(f"{lost.name} came back, and Ceph with it")
    finally:
        operator.stop()


def ceph_pods(cluster, app):
    return [p for p in cluster.get(f"/api/v1/namespaces/rook-ceph/pods?labelSelector=app%3D{app}")["items"]
            if p["status"].get("phase") == "Running" and not p["metadata"].get("deletionTimestamp")]


def ceph_writer(node):
    """A pod with a block volume and a shared one, on node."""
    claims = [{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": name, "namespace": "default"},
               "spec": {"storageClassName": cls, "accessModes": [mode], "resources": {"requests": {"storage": "1Gi"}}}}
              for name, (cls, mode) in CEPH_VOLUMES.items()]
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "ceph-writer", "namespace": "default"},
           "spec": {"nodeName": node, "terminationGracePeriodSeconds": 1,
                    "containers": [{"name": "writer", "image": "registry.k8s.io/e2e-test-images/agnhost:2.56",
                                    "args": ["pause"],
                                    "volumeMounts": [{"name": n, "mountPath": f"/{n}"} for n in CEPH_VOLUMES]}],
                    "volumes": [{"name": n, "persistentVolumeClaim": {"claimName": n}} for n in CEPH_VOLUMES]}}
    return "\n---\n".join(json.dumps(d) for d in [*claims, pod])


def ceph_write(cluster, name):
    """Writes name to both volumes, and has it on disk."""
    for volume in CEPH_VOLUMES:
        cluster.kubectl("exec", "ceph-writer", "--", "sh", "-c",
                        f"echo {volume}-{name} > /{volume}/{name}.new && sync /{volume}/{name}.new"
                        f" && mv /{volume}/{name}.new /{volume}/{name} && sync /{volume}")


PARTS = {"outages": outages, "repairs": repairs, "powers": powers, "replacements": replacements,
         "renewals": renewals, "upgrades": upgrades, "restores": restores, "ceph": ceph}
# make node-test-upgrade builds the releases that upgrades needs, so it's run
# only when it's asked for.
# Ceph needs more memory than most machines have.
BY_DEFAULT = [p for p in PARTS if p not in ("upgrades", "ceph")]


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

    def machine(self, serial):
        """The Machine with a serial number."""
        found = [m for m in self.cluster.get(MACHINES)["items"] if m.get("status", {}).get("serial") == serial]
        assert len(found) == 1, f"{len(found)} machines have the serial number {serial}"
        return found[0]

    def attested(self, machines):
        """Each machine got a token of its own."""
        made = [base64.b64decode(s["data"].get("description", "")).decode()
                for s in self.cluster.get("/api/v1/namespaces/kube-system/secrets")["items"]
                if s["type"] == "bootstrap.kubernetes.io/token"]
        for name, machine in machines.items():
            assert sum(machine in d for d in made) == 1, f"the tokens are for {made}"
            assert self.machine(name)["status"].get("lastAttested"), f"{name} isn't recorded as attested"

    def joined(self):
        found = [n["metadata"]["name"] for n in self.cluster.get("/api/v1/nodes")["items"]]
        assert set(found) == NODES.keys(), f"nodes are {found}"

    def members(self, names=tuple(CONTROL_PLANES)):
        """etcd has these control-plane nodes for members, and each one's is
        healthy. That's what it takes to lose one."""
        for name in names:
            healthy = [e["endpoint"] for e in json.loads(self.etcdctl(name, "endpoint", "health", "--cluster"))
                       if e["health"]]
            assert len(healthy) == len(names), f"{name} sees only {healthy}"

    def member_names(self, on):
        """The names of etcd's members, as one control-plane node sees them."""
        return sorted(m.get("name", "") for m in json.loads(self.etcdctl(on, "member", "list"))["members"])

    def etcdctl(self, on, *args):
        return self.cluster.kubectl(
            "exec", "-n", "kube-system", f"etcd-{on}", "--", "etcdctl", "--cacert=/etc/kubernetes/pki/etcd/ca.crt",
            "--cert=/etc/kubernetes/pki/etcd/peer.crt", "--key=/etc/kubernetes/pki/etcd/peer.key", *args, "-w", "json")

    def address(self, names=tuple(CONTROL_PLANES)):
        """The address leads to these nodes and no others, and an API server
        answers there with a certificate for it."""
        routes = set(re.findall(r"via ([\d.]+)", run("ip", "route", "show", ADDRESS).decode()))
        assert routes == {NODES[name] for name in names}, f"{ADDRESS} leads to {routes}"
        for host in (ADDRESS, ADDRESS_NAME):
            with socket.create_connection((ADDRESS, 6443), timeout=5) as s:
                self.cluster.tls.wrap_socket(s, server_hostname=host).close()

    def write(self, value):
        self.cluster.apply(json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "data": {"lost": value},
                                       "metadata": {"name": "written", "namespace": "default"}}))

    def written(self, value):
        data = self.cluster.get("/api/v1/namespaces/default/configmaps/written")["data"]
        assert data["lost"] == value, data

    def renewed(self, since, names=tuple(NODES)):
        """Every node's kubelet has reported since then, so what the API
        server says about its pods isn't from before."""
        for name in names:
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
    sites = [a for a in sys.argv[3:] if a in SITES] or ["servers"]
    parts = [a for a in sys.argv[3:] if a not in SITES] or BY_DEFAULT
    if unknown := set(parts) - PARTS.keys():
        sys.exit(f"no such part: {', '.join(sorted(unknown))}; there are {', '.join(PARTS)}")
    if len(sites) > 1:
        sys.exit(f"one site at a time: {' or '.join(SITES)}")
    global CEPH
    CEPH = "ceph" in parts
    with tempfile.TemporaryDirectory() as tmp:
        cluster = Cluster(Path(tmp))
        checks = Checks(cluster)
        make_networks()
        router = start_router(Path(tmp))
        network = cluster.network = SITES[sites[0]](cluster, image)
        if "restores" in parts:
            cluster.backups = Backups(cluster, image)
        cp1, *others = nodes = [Node(cluster, keys, i, name) for i, name in enumerate(NODES, 1)]
        if "upgrades" in parts:
            for n in nodes:
                if n.name in ONE_SLOT:
                    n.one_slot()
        makers = Path(tmp) / "makers"
        certify_tpm(others[0].work / "tpm", makers)  # the rest have no certificate
        # A site's first machine has no cluster to be recorded in.
        cluster.server = CrucibleServer(image / "crucible", image, keys, cluster.site, network.interface,
                                        network.boot, 80, machines=network.machines, dhcp=network.dhcp)
        start = time.monotonic()

        def step(message):
            print(f"PASS {message} ({time.monotonic() - start:.0f}s)", flush=True)

        try:
            cp1.announce()
            machine = re.search(r"a machine announced itself.* machine=(\w+) .*serial=cp1 ",
                                cluster.server.log.read_text())
            assert machine, "the boot server never heard of cp1"
            cp1.id = machine[1]
            cluster.server.accept(cp1.id)
            cp1.install(cp1.id)
            step("the first machine was installed")
            made = cluster.server.made(machine[1])
            cp1.vm.wait(r"crucible-agent: attested", PANIC, timeout=MINUTES)
            # Its server's files go with the server, and this one is replaced.
            cluster.use(*[f.rename(cluster.work / f.name) for f in made])
            cluster.node_admin = [f.rename(cluster.work / f.name) for f in cluster.server.node_admin(machine[1])]
            step("it attested, and sent back its CAs' certificates and the admin's")
            eventually("the API server runs", lambda: cluster.apply((image / "crds.yaml").read_text()), [cp1])
            eventually("the API server has Machines", lambda: cluster.get(MACHINES), [cp1])
            assert TOKEN not in cp1.vm.output(), "the token is in cp1's log"
            step("it made a cluster that the admin can use")

            # From here on the cluster takes its machines in.
            cluster.server.stop()
            cluster.server = CrucibleServer(image / "crucible", image, keys, cluster.site, network.interface,
                                            network.boot, 80, makers, cluster.kubeconfig, network.machines,
                                            network.dhcp)
            machines = {}
            for n, certificate in zip(others, ("Verified", "Missing", "Missing")):
                n.announce()
                machine = checks.machine(n.name)
                machines[n.name] = n.id = machine["metadata"]["name"]
                assert machine["status"]["certificate"] == certificate, machine["status"]
                assert MAC[n.name] in machine["status"]["macs"], machine["status"]
                assert not machine.get("spec", {}).get("accepted"), f"nobody accepted {n.name}"
                spec = {"accepted": True} | ({"acceptWithoutCertificate": True} if certificate == "Missing" else {})
                cluster.kubectl("patch", "machines.crucible.hyperspike.io", machines[n.name], "--type=merge",
                                "-p", json.dumps({"spec": spec}))
            step("the others announced themselves to it, and were accepted")
            # One at a time, as etcd takes one new member at a time.
            for n in others:
                n.install(machines[n.name])
                running = nodes[:nodes.index(n) + 1]
                eventually(f"{n.name} joins", lambda n=n: n.vm.wait(r"crucible-agent: kubeadm join is done", timeout=1),
                           running)
            eventually("nodes join", checks.joined, nodes)
            assert len(re.findall("gave the cluster's keys to", "".join(n.vm.output() for n in nodes))) >= 2
            assert "the cluster's keys" not in others[-1].vm.output(), "the worker asked for the cluster's keys"
            for n in others:
                assert "crucible-agent: attested" in n.vm.output(), f"{n.name} joined without attesting"
            checks.attested(machines)
            step("they were installed, attested and joined, each with its own token")

            for addon in sorted((image / "addons").glob("*.yaml")):
                # As the seed, which applies Rook's only for a Cluster with
                # rook: the ceph part does.
                if addon.read_text().startswith(WHEN):
                    continue
                manifest = re.sub(r"\$\{(CRUCIBLE_\w+)\}", lambda m: ADDONS[m[1]], addon.read_text())
                eventually(f"apply {addon.name}", lambda m=manifest: cluster.apply(m), nodes)
            eventually("nodes are Ready", checks.nodes, nodes)
            eventually("kube-system is ready", checks.system, nodes)
            step("the add-ons run and every node is Ready")
            agents(image / "crucible", cluster, nodes, step)
            network.check(image / "manager", cluster, nodes, step)

            for part in parts:
                PARTS[part](image / "manager", cluster, checks, nodes, step)
        except AssertionError as e:
            print(f"FAIL: {e}")
            describe(cluster)
            network.describe()
            if cluster.backups:
                cluster.backups.describe()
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
            if cluster.backups:
                cluster.backups.stop()
            network.stop()
            router.kill()


if __name__ == "__main__":
    main()
