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
"$HELM" template cilium cilium --repo https://helm.cilium.io --version "$CILIUM_VERSION" \
	--namespace kube-system -f "$values/cilium.values.yaml" >"$aws/20-cilium.yaml"

echo "addons/aws: CoreDNS chart $COREDNS_CHART_VERSION"
"$HELM" template coredns coredns --repo https://coredns.github.io/helm --version "$COREDNS_CHART_VERSION" \
	--namespace kube-system -f "$values/coredns.values.yaml" >"$aws/30-coredns.yaml"

echo "addons/aws: Karpenter $KARPENTER_VERSION"
{
	echo "# crucible.hyperspike.io/when: karpenter"
	"$HELM" template karpenter oci://public.ecr.aws/karpenter/karpenter --version "$KARPENTER_VERSION" \
		--namespace kube-system --include-crds -f "$values/karpenter.values.yaml"
} >"$aws/40-karpenter.yaml"
cp "$values/karpenter-nodes.yaml" "$aws/41-karpenter-nodes.yaml"

check_no_private_keys
echo "wrote $OUT"
