#!/usr/bin/env bash
# Builds what the seed image carries, into OUT (default dist/seed):
#
#   install.yaml        crucible-operator (CRDs, RBAC, Deployment), for IMG
#   agent-autonomous.yaml, agent-managed.yaml
#                       argocd-agent's agent and the trimmed Argo CD it
#                       drives, for each agent mode, in the argocd namespace
#   addons/<provider>/  what a cluster needs before crucible-operator can
#                       run, rendered from upstream charts
#
# The add-ons keep ${CRUCIBLE_*} placeholders, which the seed fills in from
# the cluster it just made (see pkg/seed/addons.go). A file whose first line
# is "# crucible.hyperspike.io/when: <condition>" is applied only when the
# condition holds.
#
# With BAREMETAL=1 it renders only the add-ons of self-managed nodes, straight
# into OUT, with the API address a site with a BGP router announces, for
# `make node-test-cluster`. The seed image has them in addons/baremetal,
# without that one: its values are the site's, not the cluster's.
#
# Chart and release versions are pinned here; bump them in a PR of their own.
set -euo pipefail

OUT=${OUT:-dist/seed}
IMG=${IMG:-controller:latest}
KUSTOMIZE=${KUSTOMIZE:-bin/kustomize}
HELM=${HELM:-helm}

ARGOCD_AGENT_VERSION=v0.11.1
ARGOCD_VERSION=v3.6.6
CILIUM_VERSION=1.20.5
COREDNS_CHART_VERSION=1.50.9
POD_IDENTITY_AGENT_VERSION=v0.3.0
KARPENTER_VERSION=1.15.4
MULTUS_VERSION=v4.3.2
WHEREABOUTS_VERSION=v0.9.4
# ceph-csi's drivers chart goes with the ceph-csi-operator Rook's chart
# carries.
ROOK_VERSION=1.21.4
CEPH_CSI_OPERATOR_VERSION=1.1.0
# The standard channel, as pivot's own test cluster has with this Cilium.
GATEWAY_API_VERSION=v1.6.3

root=$(cd "$(dirname "$0")/.." && pwd)
case "$KUSTOMIZE" in /*) ;; *) KUSTOMIZE="$KUSTOMIZE" ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Releases publish what this writes, so a private key in it, such as one a
# chart generates, would be public and the same in every cluster. Secrets hold
# them in base64, which always starts the same for each kind of key.
check_no_private_keys() {
	local kind found=0 patterns=(-e 'PRIVATE KEY-----')
	for kind in '' 'RSA ' 'EC ' 'ENCRYPTED ' 'OPENSSH '; do
		# Base64 turns three bytes at a time into text, so a prefix whose length
		# is a multiple of three encodes the same whatever follows it.
		patterns+=(-e "$(printf -- '-----BEGIN %sPRIVATE' "$kind" | head -c 21 | base64)")
	done
	grep -rlF "${patterns[@]}" "$OUT" && found=1
	if [ "$found" = 1 ]; then
		echo "error: the files above contain a private key" >&2
		return 1
	fi
}

cilium() { # <values directory>
	"$HELM" template cilium cilium --repo https://helm.cilium.io --version "$CILIUM_VERSION" \
		--namespace kube-system -f "$1/cilium.values.yaml"
}

coredns() { # <values directory>
	"$HELM" template coredns coredns --repo https://coredns.github.io/helm --version "$COREDNS_CHART_VERSION" \
		--namespace kube-system -f "$1/coredns.values.yaml"
}

# baremetal <out>: the Gateway API's CRDs, Cilium, Multus, Whereabouts, CoreDNS and Rook for self-managed
# nodes.
baremetal() {
	local out=$1 values="$root/config/addons/baremetal" upstream=https://raw.githubusercontent.com/k8snetworkplumbingwg
	mkdir -p "$out"
	cp -r "$values/multus" "$values/whereabouts" "$work"
	sed -i.bak "s/\${MULTUS_VERSION}/$MULTUS_VERSION/" "$work/multus/kustomization.yaml"
	sed -i.bak "s/\${WHEREABOUTS_VERSION}/$WHEREABOUTS_VERSION/" "$work/whereabouts/kustomization.yaml"

	echo "baremetal: Gateway API $GATEWAY_API_VERSION"
	curl -sSfL --retry 5 --retry-all-errors -o "$out/05-gateway-api.yaml" \
		"https://github.com/kubernetes-sigs/gateway-api/releases/download/$GATEWAY_API_VERSION/standard-install.yaml"

	echo "baremetal: Cilium $CILIUM_VERSION"
	cilium "$values" >"$out/10-cilium.yaml"

	echo "baremetal: Multus $MULTUS_VERSION"
	curl -sSfL --retry 5 --retry-all-errors -o "$work/multus/upstream.yaml" \
		"$upstream/multus-cni/$MULTUS_VERSION/deployments/multus-daemonset-thick.yml"
	"$KUSTOMIZE" build "$work/multus" >"$out/20-multus.yaml"

	echo "baremetal: Whereabouts $WHEREABOUTS_VERSION"
	local crds="$upstream/whereabouts/$WHEREABOUTS_VERSION/doc/crds" kind
	curl -sSfL --retry 5 --retry-all-errors -o "$work/whereabouts/upstream.yaml" "$crds/daemonset-install.yaml"
	for kind in ippools overlappingrangeipreservations nodeslicepools; do
		curl -sSfL --retry 5 --retry-all-errors -o "$work/whereabouts/$kind.yaml" "$crds/whereabouts.cni.cncf.io_$kind.yaml"
	done
	"$KUSTOMIZE" build "$work/whereabouts" >"$out/30-whereabouts.yaml"

	echo "baremetal: CoreDNS chart $COREDNS_CHART_VERSION"
	coredns "$values" >"$out/40-coredns.yaml"

	# Only for a Cluster with spec.selfManaged.rook. The operator makes the
	# CephCluster once Rook's CRDs are there (pkg/storage).
	echo "baremetal: Rook $ROOK_VERSION, ceph-csi drivers $CEPH_CSI_OPERATOR_VERSION"
	{
		echo "# crucible.hyperspike.io/when: rook"
		cat "$values/rook/namespace.yaml"
		echo "---"
		"$HELM" template rook-ceph rook-ceph --repo https://charts.rook.io/release --version "$ROOK_VERSION" \
			--namespace rook-ceph --include-crds -f "$values/rook/operator.values.yaml"
		echo "---"
		"$HELM" template ceph-csi-drivers ceph-csi-drivers --repo https://ceph.github.io/ceph-csi-operator \
			--version "$CEPH_CSI_OPERATOR_VERSION" --namespace rook-ceph -f "$values/rook/csi-drivers.values.yaml"
	} >"$out/45-rook.yaml"
}

if [ -n "${BAREMETAL:-}" ]; then
	baremetal "$OUT"
	# Only for a site with a BGP router.
	cp "$root/config/addons/baremetal/api-address.yaml" "$OUT/50-api-address.yaml"
	check_no_private_keys
	echo "wrote $OUT"
	exit
fi
mkdir -p "$OUT/addons/aws"

echo "install.yaml: crucible-operator ($IMG)"
cp -r "$root/config" "$work/config"
(cd "$work/config/manager" && "$KUSTOMIZE" edit set image "controller=$IMG")
"$KUSTOMIZE" build "$work/config/default" >"$OUT/install.yaml"

echo "agent-*.yaml: argocd-agent $ARGOCD_AGENT_VERSION, Argo CD $ARGOCD_VERSION"
git -c advice.detachedHead=false clone -q --depth 1 --branch "$ARGOCD_AGENT_VERSION" \
	https://github.com/argoproj-labs/argocd-agent.git "$work/argocd-agent"
for mode in autonomous managed; do
	argocd="$work/argocd-agent/install/kubernetes/argo-cd/agent-$mode"
	# The upstream overlays follow Argo CD's moving "stable" tag; pin it.
	sed -i.bak "s|?ref=stable|?ref=$ARGOCD_VERSION|" "$argocd/kustomization.yaml"
	# Kustomize takes only relative paths, so the overlay sits beside them.
	overlay="$work/argocd-agent/install/kubernetes/crucible-$mode"
	mkdir -p "$overlay"
	cat >"$overlay/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: argocd
resources:
  - ../argo-cd/agent-$mode
  - ../agent
images:
  - name: quay.io/argoprojlabs/argocd-agent
    newTag: $ARGOCD_AGENT_VERSION
EOF
	{
		# The upstream bases leave the namespace to whoever applies them.
		printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: argocd\n---\n'
		"$KUSTOMIZE" build "$overlay"
	} >"$OUT/agent-$mode.yaml"
done

values="$root/config/addons/aws"
aws="$OUT/addons/aws"

echo "addons/aws: EKS Pod Identity agent $POD_IDENTITY_AGENT_VERSION"
git -c advice.detachedHead=false clone -q --depth 1 --branch "$POD_IDENTITY_AGENT_VERSION" \
	https://github.com/aws/eks-pod-identity-agent.git "$work/epia"
"$HELM" template eks-pod-identity-agent "$work/epia/charts/eks-pod-identity-agent" \
	--namespace kube-system -f "$values/pod-identity-agent.values.yaml" >"$aws/10-pod-identity-agent.yaml"

echo "addons/aws: Cilium $CILIUM_VERSION"
cilium "$values" >"$aws/20-cilium.yaml"

echo "addons/aws: CoreDNS chart $COREDNS_CHART_VERSION"
coredns "$values" >"$aws/30-coredns.yaml"

echo "addons/aws: Karpenter $KARPENTER_VERSION"
{
	echo "# crucible.hyperspike.io/when: karpenter"
	"$HELM" template karpenter oci://public.ecr.aws/karpenter/karpenter --version "$KARPENTER_VERSION" \
		--namespace kube-system --include-crds -f "$values/karpenter.values.yaml"
} >"$aws/40-karpenter.yaml"
cp "$values/karpenter-nodes.yaml" "$aws/41-karpenter-nodes.yaml"

baremetal "$OUT/addons/baremetal"

check_no_private_keys
echo "wrote $OUT"
