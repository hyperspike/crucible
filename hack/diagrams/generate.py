#!/usr/bin/env python3
"""Generate the documentation diagrams.

Writes each diagram as draw.io XML to docs/img/<name>.drawio, then exports
it to docs/img/<name>.png with the draw.io desktop app's CLI, which the docs
embed. The .drawio files are kept so a diagram can also be opened in
draw.io; edits made that way are lost the next time this script runs, so
change the diagram here instead.

    python3 hack/diagrams/generate.py            # write XML and export PNGs
    python3 hack/diagrams/generate.py --xml-only # write XML only

The draw.io binary is found on PATH (drawio, draw.io) or at the macOS app
path; set DRAWIO to point elsewhere. `make docs-diagrams` runs this.
"""

import argparse
import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "img"
ICONS = Path(__file__).resolve().parent / "icons"

# A small palette, so the diagrams read as one set.
HUB = "fillColor=#dae8fc;strokeColor=#6c8ebf;"
WORKLOAD = "fillColor=#d5e8d4;strokeColor=#82b366;"
SEED = "fillColor=#fff2cc;strokeColor=#d6b656;"
CLOUD = "fillColor=#e1d5e7;strokeColor=#9673a6;"
ACCOUNT = "fillColor=#f8f4fb;strokeColor=#9673a6;dashed=1;"
EXTERNAL = "fillColor=#ffffff;strokeColor=#999999;dashed=1;"
CR = "fillColor=#ffe6cc;strokeColor=#d79b00;"
GIT = "fillColor=#f5f5f5;strokeColor=#666666;"
NOTE = "text;html=1;align=left;verticalAlign=top;fontColor=#555555;fontSize=12;whiteSpace=wrap;"

BOX = "rounded=1;whiteSpace=wrap;html=1;arcSize=8;fontSize=13;"
GROUP = ("rounded=1;whiteSpace=wrap;html=1;arcSize=3;verticalAlign=top;"
         "align=left;spacingLeft=10;spacingTop=4;fontStyle=1;fontSize=13;")
EDGE = ("edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;"
        "endFill=1;fontSize=11;labelBackgroundColor=#ffffff;")
DASHED = EDGE + "dashed=1;"
PULL = EDGE + "strokeColor=#82b366;strokeWidth=2;fontColor=#2d6a2d;"


def _logo(name):
    data = base64.b64encode((ICONS / f"{name}.svg").read_bytes()).decode()
    return f"shape=image;imageAspect=1;aspect=fixed;image=data:image/svg+xml,{data};"


def _k8s(icon):
    return ("shape=mxgraph.kubernetes.icon2;aspect=fixed;fillColor=#2875E2;"
            f"strokeColor=#ffffff;prIcon={icon};")


def _aws(icon, color):
    return ("shape=mxgraph.aws4.resourceIcon;aspect=fixed;strokeColor=#ffffff;"
            f"fillColor={color};resIcon=mxgraph.aws4.{icon};")


# Icon styles, by what they stand for.
ICON = {
    "gitea": _logo("gitea"),
    "controller": _k8s("c_m"),
    "crd": _k8s("crd"),
    "deploy": _k8s("deploy"),
    "user": _k8s("user"),
    "cm": _k8s("cm"),
    "node": _k8s("node"),
    "lambda": _aws("lambda", "#ED7100"),
    "ec2": _aws("ec2", "#ED7100"),
    "eks": _aws("eks", "#ED7100"),
}
ICON_GAP = 6


class Diagram:
    """Collects cells and renders a single-page draw.io file."""

    def __init__(self, name, title):
        self.name = name
        self.title = title
        self.cells = []
        self.next_id = 2

    def _id(self):
        self.next_id += 1
        return f"c{self.next_id}"

    def box(self, label, x, y, w, h, style, icons=(), size=28, place="left"):
        """Adds a box, with icons at its left, centred vertically ("left"),
        across its top ("top"), or at its top-left corner ("corner", for
        groups); the label is padded to clear them."""
        if icons:
            span = len(icons) * size + (len(icons) - 1) * ICON_GAP
            if place == "top":
                style += f"spacingTop={size + 8};"
                ix, iy = x + (w - span) / 2, y + 10
            elif place == "corner":
                style += f"spacingLeft={span + 16};spacingTop=8;"
                ix, iy = x + 8, y + 6
            else:
                style += f"spacingLeft={span + 14};"
                ix, iy = x + 10, y + (h - size) / 2
        cid = self._cell(label, x, y, w, h,
                         (BOX if "verticalAlign=top" not in style else "") + style)
        for i, icon in enumerate(icons):
            self._cell("", ix + i * (size + ICON_GAP), iy, size, size,
                       "html=1;" + ICON[icon])
        return cid

    def _cell(self, label, x, y, w, h, style):
        cid = self._id()
        self.cells.append(
            f'<mxCell id="{cid}" value="{escape(label, {chr(34): "&quot;"})}" '
            f'style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
        return cid

    def group(self, label, x, y, w, h, colors, icons=()):
        return self.box(label, x, y, w, h, GROUP + colors, icons, size=26, place="corner")

    def note(self, text, x, y, w, h):
        return self._cell(text, x, y, w, h, NOTE)

    def edge(self, src, dst, label="", style=EDGE, exit=None, entry=None, points=(),
             label_at=None):
        """Adds an edge. label_at moves the label along it, from -1 (at the
        source) to 1 (at the target); the default is the middle."""
        cid = self._id()
        extra = ""
        if exit:
            extra += f"exitX={exit[0]};exitY={exit[1]};exitDx=0;exitDy=0;"
        if entry:
            extra += f"entryX={entry[0]};entryY={entry[1]};entryDx=0;entryDy=0;"
        at = f' x="{label_at}"' if label_at is not None else ""
        geo = f'<mxGeometry{at} relative="1" as="geometry"/>'
        if points:
            pts = "".join(f'<mxPoint x="{px}" y="{py}"/>' for px, py in points)
            geo = (f'<mxGeometry{at} relative="1" as="geometry"><Array as="points">{pts}'
                   '</Array></mxGeometry>')
        self.cells.append(
            f'<mxCell id="{cid}" value="{escape(label, {chr(34): "&quot;"})}" '
            f'style="{style}{extra}" edge="1" parent="1" source="{src}" target="{dst}">'
            f'{geo}</mxCell>')
        return cid

    def xml(self):
        body = "\n        ".join(self.cells)
        return f"""<mxfile host="crucible hack/diagrams/generate.py">
  <diagram id="{self.name}" name="{escape(self.title)}">
    <mxGraphModel grid="0" page="0" background="#ffffff" math="0" shadow="0">
      <root>
        <mxCell id="0"/>
        <mxCell id="1" parent="0"/>
        {body}
      </root>
    </mxGraphModel>
  </diagram>
</mxfile>
"""


def architecture():
    d = Diagram("architecture", "Hub and workload clusters")

    # The hub's account, on the left.
    d.group("hub cloud account", 20, 20, 520, 500, ACCOUNT)
    d.group("hub cluster", 40, 60, 480, 310, HUB, icons=["eks"])
    git = d.box("<b>Gitea</b><br>infra repo", 60, 105, 200, 60, GIT, icons=["gitea"])
    principal = d.box("<b>Argo CD</b> +<br>argocd-agent principal", 290, 105, 210, 60, HUB,
                      icons=["deploy"])
    hubop = d.box("<b>crucible-operator</b><br>reconciles the hub's own resources;<br>"
                  "launches Seeds for workload clusters", 60, 195, 440, 70, HUB,
                  icons=["controller"])
    d.box("the hub's own<br>Cluster, Network, NodePools", 60, 290, 200, 60, CR, icons=["crd"])
    d.box("Seeds + workload<br>manifests ConfigMaps", 290, 290, 210, 60, CR, icons=["crd"])
    hubcloud = d.box("<b>hub cloud resources</b><br>network, control plane, system node pool, "
                     "IAM identities", 40, 410, 480, 80, CLOUD)

    # A workload account, on the right.
    d.group("workload cloud account (one per cluster, or shared)", 700, 20, 520, 500, ACCOUNT)
    seed = d.box("<b>seed</b>: function (Lambda) or instance (AMI)<br>runs once, with the "
                 "account's own role", 720, 60, 480, 60, SEED, icons=["lambda", "ec2"])
    d.group("workload cluster", 720, 170, 480, 210, WORKLOAD, icons=["eks"])
    agent = d.box("<b>argocd-agent</b><br>(autonomous)", 740, 215, 200, 60, WORKLOAD,
                  icons=["deploy"])
    wop = d.box("<b>crucible-operator</b><br>reconciles itself", 970, 215, 210, 60, WORKLOAD,
                icons=["controller"])
    d.box("its own Cluster, Network, NodePools,<br>Identities, synced from the hub's infra repo",
          740, 300, 360, 60, CR, icons=["crd"])
    wcloud = d.box("<b>workload cloud resources</b><br>network, control plane, system node "
                   "pool, IAM identities", 720, 410, 480, 80, CLOUD)

    d.edge(git, principal, "", exit=(1, 0.5), entry=(0, 0.5))
    d.edge(hubop, hubcloud, "reconciles (Go SDK)", style=DASHED, exit=(0.49, 1),
           entry=(0.49, 0), label_at=0.6)
    d.edge(hubop, seed, "invoke only, once", exit=(1, 0.3), entry=(0, 0.5),
           points=[(620, 216), (620, 90)], label_at=-0.75)
    d.edge(agent, principal, "pulls (outbound mTLS)", style=PULL, exit=(0, 0.3),
           entry=(1, 0.5), points=[(660, 233), (660, 135)], label_at=0.6)
    d.edge(seed, wop, "creates the cluster,<br>installs operator + agent", exit=(0.8, 1),
           entry=(0.43, 0))
    d.edge(wop, wcloud, "reconciles (Go SDK)", style=DASHED, exit=(0.81, 1), entry=(0.875, 0),
           label_at=0.6)
    d.note("The hub can only invoke a workload account's seed. After the seed, each cluster "
           "reconciles its own cloud resources with its own identity; Karpenter (not crucible) "
           "owns every node outside the system pool.", 20, 535, 1200, 40)
    return d


def hub_bootstrap():
    d = Diagram("hub-bootstrap", "Bootstrapping a hub")
    you = d.box("<b>you</b><br>crucible bootstrap<br>-f hub/ --cluster hub", 20, 150, 200, 80,
                EXTERNAL, icons=["user"])
    d.group("hub cloud account", 300, 20, 600, 470, ACCOUNT)
    cloud = d.box("<b>cloud resources</b>, each Ready before the next:<br>Network → Cluster → "
                  "Identities → NodePools<br>tagged crucible.hyperspike.io/managed-by",
                  320, 60, 560, 80, CLOUD)
    d.group("hub cluster", 320, 170, 560, 300, HUB, icons=["eks"])
    op = d.box("<b>crucible-operator</b><br>+ the hub's own CRs", 340, 215, 240, 70, HUB,
               icons=["controller"])
    pivot = d.box("<b>pivot</b>: Gitea, Argo CD,<br>cert-manager, ...", 620, 215, 240, 70, HUB,
                  icons=["deploy"])
    infra = d.box("<b>infra repo</b><br>hub/*.yaml", 620, 360, 240, 70, GIT, icons=["gitea"])
    argo = d.box("<b>Argo CD</b> owns the<br>hub's CRs from now on", 340, 360, 240, 70, HUB,
                 icons=["crd"])

    d.edge(you, cloud, "1. creates (your credentials)", exit=(0.5, 0), entry=(0, 0.5),
           points=[(120, 100)])
    d.edge(you, op, "2. installs, applies", exit=(1, 0.5), entry=(0, 0.5))
    d.edge(you, pivot, "3. pivot run", exit=(0.5, 1), entry=(0.5, 1),
           points=[(120, 300), (600, 300), (600, 320), (740, 320)])
    d.edge(you, infra, "4. commits hub/", exit=(0.5, 1), entry=(0.5, 1),
           points=[(120, 460), (740, 460)])
    d.edge(infra, argo, "5. syncs", exit=(0, 0.5), entry=(1, 0.5))
    d.edge(op, cloud, "6. adopts by tag,<br>then reconciles", style=DASHED, exit=(0.5, 0),
           entry=(0.39, 1))
    d.note("Steps 1 and 2 are one command. From step 6 on, the hub's crucible-operator runs "
           "with its own Identity (EKS Pod Identity, GKE or Azure Workload Identity), and your "
           "credentials are no longer needed.", 20, 505, 880, 40)
    return d


def workload_bootstrap():
    d = Diagram("workload-bootstrap", "Bootstrapping a workload cluster")
    d.group("hub cluster", 20, 20, 420, 420, HUB, icons=["eks"])
    infra = d.box("<b>infra repo</b><br>clusters/prod-use1/", 40, 65, 380, 60, GIT, icons=["gitea"])
    argo = d.box("<b>Argo CD</b> applies the Seed<br>and its manifests ConfigMap", 40, 155, 380,
                 60, HUB, icons=["crd", "cm"])
    seedctl = d.box("<b>crucible-operator</b><br>Seed controller", 40, 245, 380, 60, HUB,
                    icons=["controller"])
    principal = d.box("<b>argocd-agent principal</b>", 40, 350, 380, 60, HUB, icons=["deploy"])

    d.group("workload cloud account", 520, 20, 560, 420, ACCOUNT)
    seed = d.box("<b>seed</b> function or instance<br>runs crucible seed", 540, 65, 520, 60,
                 SEED, icons=["lambda", "ec2"])
    cloud = d.box("<b>cloud resources</b><br>Network → Cluster →<br>Identities → NodePools",
                  820, 150, 240, 70, CLOUD)
    d.group("workload cluster", 540, 250, 520, 175, WORKLOAD, icons=["eks"])
    wop = d.box("<b>crucible-operator</b><br>+ its own CRs", 560, 300, 230, 70, WORKLOAD,
                icons=["controller"])
    agent = d.box("<b>argocd-agent</b>", 810, 300, 230, 70, WORKLOAD, icons=["deploy"])

    d.edge(infra, argo, "1. merge", exit=(0.5, 1), entry=(0.5, 0))
    d.edge(argo, seedctl, "2. Seed", exit=(0.5, 1), entry=(0.5, 0))
    d.edge(seedctl, seed, "3. invoke with payload", exit=(1, 0.3), entry=(0, 0.5),
           points=[(480, 263), (480, 95)])
    d.edge(seed, cloud, "4. creates", exit=(0.8, 1), entry=(0.567, 0))
    d.edge(seed, wop, "5. installs add-ons,<br>operator, agent, CRs", exit=(0.346, 1),
           entry=(0.696, 0))
    d.edge(agent, principal, "6. connects (outbound mTLS)", style=PULL, exit=(0.5, 1),
           entry=(1, 0.5), points=[(925, 400), (440, 400)])
    d.edge(wop, cloud, "7. adopts by tag,<br>reconciles itself", style=DASHED, exit=(0.98, 0),
           entry=(0, 0.5), points=[(785, 185)], label_at=-0.4)
    d.note("8. The seed reports success once what it installed runs, the agent included; the hub cleans the seed up "
           "and marks the Seed Complete. From then on clusters/prod-use1/ reaches the workload "
           "through argocd-agent, and only the workload cluster can change its cloud resources.",
           20, 455, 1060, 50)
    return d


def resources():
    d = Diagram("resources", "How the kinds refer to each other")
    pc = d.box("<b>ProviderConfig</b> (cluster-scoped)<br>cloud, region, account, credentials",
               300, 20, 320, 60, CR, icons=["crd"])
    net = d.box("<b>Network</b><br>VPC / VNet", 20, 170, 180, 60, CR, icons=["crd"])
    cl = d.box("<b>Cluster</b><br>role Hub or Workload", 300, 170, 220, 60, CR, icons=["crd"])
    np = d.box("<b>NodePool</b><br>system nodes", 600, 170, 180, 60, CR, icons=["crd"])
    ident = d.box("<b>Identity</b><br>cloud role ↔ ServiceAccount", 600, 270, 260, 60, CR,
                  icons=["crd"])
    seed = d.box("<b>Seed</b> (hub only)", 20, 380, 200, 50, SEED, icons=["crd"])
    cm = d.box("<b>ConfigMap</b><br>a workload's own resources", 300, 375, 260, 60, GIT,
               icons=["cm"])

    d.edge(cl, net, "networkRef", exit=(0, 0.5), entry=(1, 0.5))
    d.edge(np, cl, "clusterRef", exit=(0, 0.5), entry=(1, 0.5))
    d.edge(ident, cl, "clusterRef", exit=(0, 0.5), entry=(0.75, 1))
    d.edge(cl, pc, "providerConfigRef<br>(every managed kind)", exit=(0.5, 0), entry=(0.5, 1))
    d.edge(seed, cm, "manifests", exit=(1, 0.5), entry=(0, 0.5))
    d.edge(seed, pc, "providerConfigRef<br>(launch credentials)", style=DASHED, exit=(0, 0.5),
           entry=(0, 0.5), points=[(5, 405), (5, 50)], label_at=0.4)
    d.note("Arrows point at what a resource names. Network, Cluster, NodePool and Identity are "
           "managed kinds: each waits for what it names to be Ready, finds its cloud resource "
           "by crucible's tags (so it adopts what a seed made), and honours deletionPolicy "
           "(Orphan by default).", 20, 460, 840, 50)
    return d


def self_managed_boot():
    d = Diagram("self-managed-boot", "A self-managed node's image and boot")

    # The disk, on the left: A/B slots for the kernel and the root, one
    # persistent partition.
    d.group("node disk", 20, 20, 400, 470, GIT)
    esp = d.group("EFI system partition", 40, 60, 360, 130, GIT)
    d.box("<b>kernel A</b> (booted)<br>EFI stub; built-in<br>initramfs, cmdline", 55, 100,
          160, 75, CR)
    d.box("<b>kernel B</b> (new)<br>signed for<br>Secure Boot", 225, 100, 160, 75, CR)
    roots = d.group("root partitions", 40, 210, 360, 110, GIT)
    d.box("<b>root A</b><br>read-only, dm-verity", 55, 245, 160, 60, CR)
    root_b = d.box("<b>root B</b><br>read-only, dm-verity", 225, 245, 160, 60, CR)
    writer = d.box("<b>crucible-agent</b><br>writes the inactive slot, sets BootNext", 40, 340,
                   360, 55, SEED)
    d.box("<b>/var</b> (persistent)<br>kubelet, runtime and etcd state", 40, 415, 360, 60,
          WORKLOAD)

    # The boot, on the right, top to bottom.
    s1 = d.box("<b>UEFI boot manager</b><br>BootNext (once), else BootOrder", 500, 40, 360, 55,
               EXTERNAL)
    s2 = d.box("<b>Secure Boot</b><br>the firmware checks the kernel's signature", 500, 125,
               360, 55, EXTERNAL)
    s3 = d.box("<b>crucible-init, stage 1</b> (initramfs)<br>sets up the dm-verity root",
               500, 210, 360, 55, HUB)
    s4 = d.box("<b>crucible-init, stage 2</b> (PID 1)<br>switch_root, then services",
               500, 295, 360, 55, HUB)
    s5 = d.box("<b>crucible-agent</b><br>kubelet Ready → slot first in BootOrder", 500, 380,
               360, 55,
               WORKLOAD, icons=["controller"])

    d.edge(s1, s2, exit=(0.5, 1), entry=(0.5, 0))
    d.edge(s2, s3, exit=(0.5, 1), entry=(0.5, 0))
    d.edge(s3, s4, exit=(0.5, 1), entry=(0.5, 0))
    d.edge(s4, s5, exit=(0.5, 1), entry=(0.5, 0))
    d.edge(s1, esp, "boots a kernel", style=DASHED, exit=(0, 0.5), entry=(1, 0.5))
    d.edge(s4, roots, "mounts", style=DASHED, exit=(0, 0.5), entry=(1, 0.5))
    d.edge(writer, root_b, "writes B", exit=(0.75, 0), entry=(0.5, 1))
    d.edge(s5, s1, "never Ready: panic<br>or watchdog reboot;<br>BootNext is spent,<br>"
           "BootOrder boots<br>the old slot",
           style=DASHED + "strokeColor=#b85450;fontColor=#b85450;", exit=(1, 0.5),
           entry=(1, 0.5), points=[(960, 407), (960, 67)])
    d.note("No bootloader: the firmware starts a signed kernel directly. An upgrade writes the "
           "inactive slot and tries it once with BootNext; a boot that never reaches Ready "
           "rolls itself back with no one logging in.", 20, 505, 900, 40)
    return d


def self_managed_bootstrap():
    d = Diagram("self-managed-bootstrap", "Bootstrapping a self-managed cluster")
    d.group("cloud account or bare metal", 20, 20, 1000, 525, ACCOUNT)
    seed = d.box("<b>seed</b> runs crucible seed: creates the machines, each with its "
                 "machine config as user-data", 40, 60, 960, 60, SEED, icons=["ec2"])
    d.group("self-managed cluster", 40, 160, 960, 365, WORKLOAD)
    cp1 = d.box("<b>control plane 1</b><br>kubeadm init", 60, 210, 280, 75, WORKLOAD,
                icons=["node"])
    cp2 = d.box("<b>control planes 2, 3</b><br>kubeadm join --control-plane", 60, 335, 280, 60,
                WORKLOAD, icons=["node"])
    workers = d.box("<b>workers</b><br>kubeadm join", 60, 435, 280, 60, WORKLOAD,
                    icons=["node"])
    store = d.box("<b>datastore</b><br>stacked etcd, external etcd<br>or kine", 420, 210, 220,
                  75, CLOUD)
    op = d.box("<b>crucible-operator</b><br>owns its machines, tokens<br>and upgrades", 680,
               300, 300, 75, WORKLOAD, icons=["controller"])
    d.box("<b>argocd-agent</b>", 680, 435, 300, 60, WORKLOAD, icons=["deploy"])

    d.edge(seed, cp1, "1. machine + config", exit=(0.1667, 1), entry=(0.5, 0), label_at=-0.6)
    d.edge(cp1, store, "2. init", exit=(1, 0.5), entry=(0, 0.5))
    d.edge(cp2, cp1, "3. join (token + CA hash)", exit=(0.5, 0), entry=(0.5, 1))
    d.edge(workers, cp2, "join", exit=(0.5, 0), entry=(0.5, 1))
    d.edge(seed, op, "4. installs operator + agent,<br>applies the cluster's CRs",
           exit=(0.8229, 1), entry=(0.5, 0))
    d.edge(op, workers, "5. issues tokens,<br>scales, upgrades", style=DASHED, exit=(0, 0.5),
           entry=(1, 0.5), points=[(660, 337), (660, 465)], label_at=0.5)
    d.note("Bootstrap tokens expire. After the handoff the cluster's own operator issues fresh "
           "ones per NodePool, so nothing long-lived stays in user-data, and no other cluster "
           "can change this one's machines.", 20, 560, 1000, 40)
    return d


def self_managed_upgrade():
    d = Diagram("self-managed-upgrade", "Rolling out a new node image")
    n1 = d.box("<b>crucible-operator</b><br>picks the next node", 20, 20, 300, 70, WORKLOAD,
               icons=["controller"])
    n2 = d.box("<b>cordon and drain</b><br>always: no reboot keeps<br>containers running", 360,
               20, 300, 70, WORKLOAD)
    n3 = d.box("<b>control plane only</b>: etcd healthy<br>with quorum without this member<br>"
               "(skipped for kine)", 700, 20, 300, 70, HUB)

    rep = d.group("Replace (default on clouds)", 20, 140, 560, 190, GIT)
    d.box("create a machine from the new image and config", 40, 185, 520, 55, CLOUD)
    r2 = d.box("wait for it to be Ready, then delete the old one", 40, 260, 520, 55, CLOUD)
    inp = d.group("InPlace (bare metal, dedicated)", 630, 140, 440, 190, GIT)
    d.box("<b>crucible-agent</b> (gRPC Upgrade)<br>writes the inactive slot", 650, 185, 400,
          55, SEED, icons=["controller"])
    i2 = d.box("<b>crucible-init</b>: <b>kexec</b> (new kernel) ·<br><b>soft-reboot</b> "
               "(userspace only) · <b>full reboot</b>", 650, 260, 400, 55, HUB)

    n4 = d.box("<b>kubelet Ready</b><br>agent marks the boot good", 360, 380, 320, 60, WORKLOAD)
    n5 = d.box("<b>uncordon</b><br>then the next node", 760, 380, 310, 60, WORKLOAD)
    fail = d.box("<b>stop the rollout</b><br>condition on the NodePool<br>or Cluster", 20, 380,
                 220, 60, "fillColor=#f8cecc;strokeColor=#b85450;")

    d.edge(n1, n2, exit=(1, 0.5), entry=(0, 0.5))
    d.edge(n2, n3, exit=(1, 0.5), entry=(0, 0.5))
    d.edge(n3, rep, "strategy: Replace", exit=(0.2, 1), entry=(0.5, 0),
           points=[(760, 115), (300, 115)])
    d.edge(n3, inp, "InPlace", exit=(0.5, 1), entry=(0.5, 0))
    d.edge(r2, n4, exit=(0.5, 1), entry=(0.25, 0))
    d.edge(i2, n4, exit=(0.5, 1), entry=(0.75, 0))
    d.edge(n4, n5, exit=(1, 0.5), entry=(0, 0.5))
    d.edge(n4, fail, "never Ready", style=DASHED + "strokeColor=#b85450;fontColor=#b85450;",
           exit=(0, 0.5), entry=(1, 0.5))
    d.note("The cluster's own operator drives every rollout, one node at a time (maxUnavailable "
           "for workers). An in-place boot that fails also rolls the node back to its previous "
           "slot (see the boot diagram).", 20, 460, 1050, 40)
    return d


def self_managed_node():
    d = Diagram("self-managed-node", "The processes on a self-managed node")
    op = d.box("<b>crucible-operator</b><br>the cluster's own, in a pod", 40, 20, 300, 60,
               WORKLOAD, icons=["controller"])
    d.group("node", 20, 110, 840, 440, GIT, icons=["node"])
    agent = d.box("<b>crucible-agent</b> (Rust)<br>gRPC: machine config, kubeadm,<br>"
                  "slot writes, boot marking, logs", 40, 170, 300, 100, SEED)
    devd = d.box("<b>udevd</b>; iscsid,<br>multipathd, dmeventd", 380, 190, 140, 60,
                 WORKLOAD)
    ctrd = d.box("<b>CRI-O</b><br>+ crun", 540, 190, 140, 60, WORKLOAD)
    kubelet = d.box("<b>kubelet</b><br>cgroupfs driver", 700, 190, 140, 60, WORKLOAD)
    init = d.box("<b>crucible-init</b> (PID 1, Rust)<br>mounts, reaps, supervises a fixed list "
                 "of services, reboots, kexec, soft-reboot · nothing from the network",
                 40, 340, 800, 70, HUB)
    d.box("<b>kernel</b> · read-only dm-verity root · persistent /var", 40, 460, 800, 60,
          CLOUD)

    d.edge(op, agent, "gRPC over mTLS<br>(machine CA)", style=PULL, exit=(0.5, 1),
           entry=(0.5, 0))
    d.edge(agent, init, "Unix socket: reboot mode,<br>service status, logs", style=DASHED,
           exit=(0.8, 1), entry=(0.3, 0))
    d.edge(init, agent, "starts,<br>restarts", exit=(0.1, 0), entry=(0.2667, 1))
    d.edge(init, devd, exit=(0.5125, 0), entry=(0.5, 1))
    d.edge(init, ctrd, exit=(0.7125, 0), entry=(0.5, 1))
    d.edge(init, kubelet, "supervises", exit=(0.9125, 0), entry=(0.5, 1))
    d.note("PID 1 never parses network input: if it exits, the kernel panics. The agent can "
           "crash and be restarted without taking the node down, and its API works whether or "
           "not Kubernetes does.", 20, 565, 840, 40)
    return d


def self_managed_baremetal():
    d = Diagram("self-managed-baremetal", "Provisioning a bare-metal machine")

    # The site's side, on the left.
    d.group("boot server: the seed's, then the cluster's own", 20, 20, 380, 240, HUB)
    pdhcp = d.box("<b>proxyDHCP</b><br>network-boot options only", 40, 65, 340, 55, HUB)
    http = d.box("<b>HTTPS</b><br>signed installer and node kernels,<br>root images, machine configs after "
                 "attestation", 40, 150, 340, 85, HUB)
    op = d.box("<b>crucible-operator</b><br>accepts machines, drives BMCs", 20, 300, 380, 60,
               WORKLOAD, icons=["controller"])
    d.box("<b>site DHCP</b><br>hands out addresses, unchanged", 20, 400, 380, 55, EXTERNAL)

    # The machine, on the right, top to bottom.
    d.group("bare-metal machine", 500, 20, 420, 470, GIT)
    bmc = d.box("<b>BMC</b> (Redfish, else IPMI)<br>one-time network boot, power cycle",
                520, 65, 380, 55, EXTERNAL)
    fw = d.box("<b>UEFI HTTP Boot</b><br>Secure Boot checks the installer kernel", 520, 150, 380, 55,
               EXTERNAL)
    inst = d.box("<b>installer</b>: crucible-agent in install mode<br>enrols BMC credentials in band (IPMI)",
                 520, 235, 380, 60, SEED)
    disk = d.box("<b>disk</b><br>first slot written, BootOrder set", 520, 325, 380, 55, CR)
    run = d.box("<b>reboot</b> into the installed node,<br>kubeadm join", 520, 410, 380, 60,
                WORKLOAD, icons=["node"])

    d.edge(op, bmc, "1. Redfish (out of band)", exit=(0, 0.5), entry=(0.5, 0),
           points=[(6, 330), (6, 6), (710, 6)], label_at=0.3)
    d.edge(bmc, fw, "power cycle", exit=(0.5, 1), entry=(0.5, 0))
    d.edge(fw, pdhcp, "2. boot options", exit=(0, 0.3), entry=(1, 0.5),
           points=[(430, 166), (430, 92)], label_at=-0.2)
    d.edge(fw, http, "3. installer", exit=(0, 0.8), entry=(1, 0.5))
    d.edge(inst, http, "4. attests with the TPM; fetches<br>config, root and kernel", exit=(0, 0.5),
           entry=(1, 0.85), points=[(450, 265), (450, 222)], label_at=-0.75)
    d.edge(inst, disk, "5. checks verity, writes", exit=(0.5, 1), entry=(0.5, 0))
    d.edge(disk, run, "6.", exit=(0.5, 1), entry=(0.5, 0))
    d.note("The site's DHCP keeps handing out addresses; proxyDHCP only adds the boot options. "
           "PID 1 never touches the network: crucible-init starts the agent, which does the "
           "fetching. A machine gets secrets only after its TPM proves who it is and it has "
           "been accepted.", 20, 505, 900, 55)
    return d


def self_managed_network_devices():
    d = Diagram("self-managed-network-devices", "Clusters sharing a site's network devices")
    d.group("site", 20, 20, 960, 360, ACCOUNT)
    a = d.box("<b>cluster A</b><br>crucible-operator<br>mode: Apply", 40, 80, 200, 90,
              WORKLOAD, icons=["controller"])
    d.group("router or switch (RouterOS, UniFi)", 320, 60, 340, 290, CLOUD)
    ea = d.box("entries tagged <b>cluster=a</b><br>BGP peers, switch ports, DNS", 340, 105,
               300, 60, CR)
    eb = d.box("entries tagged <b>cluster=b</b>", 340, 190, 300, 60, CR)
    d.box("<b>untagged</b>: the administrator's own<br>configuration, never touched", 340,
          275, 300, 60, EXTERNAL)
    b = d.box("<b>cluster B</b><br>crucible-operator<br>mode: Render", 720, 80, 240, 90,
              WORKLOAD, icons=["controller"])
    admin = d.box("<b>administrator</b><br>reviews and applies", 720, 250, 240, 70, EXTERNAL,
                  icons=["user"])

    d.edge(a, ea, "its own,<br>by tag", exit=(1, 0.6), entry=(0, 0.5))
    d.edge(b, admin, "rendered script<br>(ConfigMap)", exit=(0.5, 1), entry=(0.5, 0))
    d.edge(admin, eb, "applies", exit=(0, 0.5), entry=(1, 0.5), points=[(690, 285), (690, 220)])
    d.note("Every entry crucible makes carries its ownership tags in a comment. A cluster finds "
           "entries only by its own tags, and never changes or deletes one without them. Each "
           "cluster has its own device user, so the device's log shows who changed what.",
           20, 395, 960, 55)
    return d


DIAGRAMS = [architecture, hub_bootstrap, workload_bootstrap, resources, self_managed_boot,
            self_managed_bootstrap, self_managed_upgrade, self_managed_node,
            self_managed_baremetal, self_managed_network_devices]


def drawio_binary():
    if os.environ.get("DRAWIO"):
        return os.environ["DRAWIO"]
    for name in ("drawio", "draw.io"):
        found = shutil.which(name)
        if found:
            return found
    mac = "/Applications/draw.io.app/Contents/MacOS/draw.io"
    return mac if os.path.exists(mac) else None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--xml-only", action="store_true", help="don't export PNGs")
    args = parser.parse_args()

    OUT.mkdir(parents=True, exist_ok=True)
    sources = []
    for build in DIAGRAMS:
        d = build()
        path = OUT / f"{d.name}.drawio"
        path.write_text(d.xml())
        sources.append(path)
        print(f"wrote {path.relative_to(ROOT)}")

    if args.xml_only:
        return 0
    binary = drawio_binary()
    if not binary:
        print("draw.io not found; install the desktop app or set DRAWIO", file=sys.stderr)
        return 1
    for src in sources:
        png = src.with_suffix(".png")
        subprocess.run([binary, "--export", "--format", "png", "--scale", "2",
                        "--border", "20", "--output", str(png), str(src)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f"exported {png.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
