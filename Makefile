# Image URL to use all building/pushing image targets
IMG ?= controller:latest
comma := ,
# YEAR defines the year value used for substituting the YEAR placeholder in the boilerplate header.
YEAR ?= $(shell date +%Y)

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	"$(CONTROLLER_GEN)" rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	"$(CONTROLLER_GEN)" object paths="./..."

.PHONY: proto
proto: protoc-gen-go protoc-gen-go-grpc ## Generate internal/nodeapi from the node agent's protocol buffers (needs protoc).
	PATH="$(LOCALBIN):$$PATH" protoc -I node/crates/agent/proto \
		--go_out=. --go_opt=module=hyperspike.io/crucible \
		--go-grpc_out=. --go-grpc_opt=module=hyperspike.io/crucible \
		node/crates/agent/proto/crucible/node/v1/agent.proto

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
test: test-unit test-integration ## Run the unit and integration tests.

# Where envtest's API server is, for the tests that start one.
ENVTEST_ENV = KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)"

.PHONY: test-unit
test-unit: manifests generate fmt vet setup-envtest ## Run the unit tests, the controllers' against envtest.
	$(ENVTEST_ENV) go test $$(go list ./... | grep -v /crucible/test/) -coverprofile cover.out

.PHONY: test-integration
test-integration: manifests generate fmt vet setup-envtest ## Run a whole seed between a hub and a workload API server (envtest).
	$(ENVTEST_ENV) go test ./test/integration/ -coverpkg=./... -coverprofile cover-integration.out

# An S3 API for internal/backup's tests: SeaweedFS, as voucher's e2e tests
# use, because MinIO no longer publishes images. It checks signatures.
SEAWEEDFS_IMAGE ?= chrislusf/seaweedfs:4.53

.PHONY: test-s3
test-s3: ## Test the backups' S3 client against SeaweedFS (needs Docker).
	$(CONTAINER_TOOL) run -d --rm --name crucible-s3-test -p 127.0.0.1:18333:8333 \
		-v "$(CURDIR)/hack/s3-test:/etc/s3:ro" $(SEAWEEDFS_IMAGE) server -dir=/data -s3 -s3.config=/etc/s3/s3.json
	trap '$(CONTAINER_TOOL) stop crucible-s3-test >/dev/null' EXIT; \
	for i in $$(seq 60); do nc -z 127.0.0.1 18333 && break; sleep 1; done; sleep 3; \
	BACKUP_TEST_S3=http://127.0.0.1:18333 AWS_ACCESS_KEY_ID=crucible AWS_SECRET_ACCESS_KEY=crucible-secret \
		go test -count=1 -run TestAgainstAStore -v ./internal/backup/

# TODO(user): To use a different vendor for e2e tests, modify the setup under 'tests/e2e'.
# The default setup assumes Kind is pre-installed and builds/loads the Manager Docker image locally.
# kubectl kuberc is disabled by default for test isolation; enable with:
# - KUBECTL_KUBERC=true
# CertManager is installed by default; skip with:
# - CERT_MANAGER_INSTALL_SKIP=true
KIND_CLUSTER ?= crucible-test-e2e
# The one that kind v0.33.0 uses, from Google's mirror of Docker Hub.
KIND_IMAGE ?= mirror.gcr.io/kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5

.PHONY: setup-test-e2e
setup-test-e2e: ## Set up a Kind cluster for e2e tests if it does not exist
	@command -v $(KIND) >/dev/null 2>&1 || { \
		echo "Kind is not installed. Please install Kind manually."; \
		exit 1; \
	}
	@case "$$($(KIND) get clusters)" in \
		*"$(KIND_CLUSTER)"*) \
			echo "Kind cluster '$(KIND_CLUSTER)' already exists. Skipping creation." ;; \
		*) \
			echo "Creating Kind cluster '$(KIND_CLUSTER)'..."; \
			$(KIND) create cluster --name $(KIND_CLUSTER) --image $(KIND_IMAGE) ;; \
	esac

.PHONY: test-e2e
test-e2e: setup-test-e2e manifests generate fmt vet ## Run the e2e tests. Expected an isolated environment using Kind.
	KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) go test -tags=e2e ./test/e2e/ -v -ginkgo.v
	$(MAKE) cleanup-test-e2e

.PHONY: cleanup-test-e2e
cleanup-test-e2e: ## Tear down the Kind cluster used for e2e tests
	@$(KIND) delete cluster --name $(KIND_CLUSTER)

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter, without gosec
	"$(GOLANGCI_LINT)" run --disable gosec

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	"$(GOLANGCI_LINT)" run --fix

.PHONY: gosec
gosec: golangci-lint ## Run gosec, the security linter, in golangci-lint.
	"$(GOLANGCI_LINT)" run --enable-only gosec

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	"$(GOLANGCI_LINT)" config verify

##@ Node image

NODE_IMAGE ?= dist/node
# Holds db.key and db.crt, which sign the node's kernel. A development key is
# made there if there's none.
NODE_KEYS ?= dist/node-keys
NODE_TOOLS = $(CONTAINER_TOOL) run --rm $(if $(wildcard /dev/kvm),--device /dev/kvm) \
	--cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 -e PYTHONDONTWRITEBYTECODE=1 \
	-v "$(CURDIR)/node":/node:ro -v "$(abspath $(NODE_IMAGE))":/image -v "$(abspath $(NODE_KEYS))":/keys crucible-node-tools

# A directory with the layers that rarely change, the kernel's above all. CI
# keeps it between runs; locally Docker has its own cache.
NODE_CACHE ?=
# release.json's version, for people: nothing checks it.
NODE_RELEASE ?= $(shell git describe --always --dirty 2>/dev/null | tr -c 'A-Za-z0-9._+\n-' _ || echo dev)
NODE_BUILD = $(CONTAINER_TOOL) buildx build $(if $(NODE_CACHE),--builder crucible-builder \
	$(if $(wildcard $(NODE_CACHE)/index.json),--cache-from type=local$(comma)src=$(NODE_CACHE)))

.PHONY: node-cache
node-cache: buildx-builder ## Build the layers that rarely change into NODE_CACHE.
	$(NODE_BUILD) --target slow --output type=cacheonly \
		--cache-to type=local,dest="$(NODE_CACHE).new",mode=max,compression=zstd node
	rm -rf "$(NODE_CACHE)" && mv "$(NODE_CACHE).new" "$(NODE_CACHE)"

.PHONY: node-lint
node-lint: $(if $(NODE_CACHE),buildx-builder) ## Check the formatting of the node's Rust code, lint it and run its unit tests.
	$(NODE_BUILD) --target check node

.PHONY: node-tools
node-tools: $(if $(NODE_CACHE),buildx-builder)
	$(NODE_BUILD) --target tools -t crucible-node-tools --load node

.PHONY: node-image
node-image: node-tools ## Build the node's signed kernel, root and hash tree into dist/node.
	mkdir -p "$(NODE_IMAGE)" "$(NODE_KEYS)"
	$(NODE_BUILD) --target image --build-arg RELEASE_VERSION="$(NODE_RELEASE)" -o type=local,dest="$(NODE_IMAGE)" node
	$(NODE_TOOLS) sh /node/image/sign.sh /image /keys

.PHONY: node-test
node-test: node-image ## Boot the node image in a UEFI VM with Secure Boot on (uses KVM if it's there).
	CGO_ENABLED=0 GOOS=linux go build -o "$(NODE_IMAGE)/crucible" ./cmd/crucible
	$(NODE_TOOLS) python3 /node/test/boot.py /image /keys
	$(NODE_TOOLS) python3 /node/test/watchdog.py /image /keys
	$(NODE_TOOLS) python3 /node/test/var.py /image /keys /image/crucible
	$(NODE_TOOLS) python3 /node/test/config.py /image /keys
	$(NODE_TOOLS) python3 /node/test/attest.py /image /keys
	$(NODE_BUILD) --target kexec-test -o type=local,dest="$(NODE_IMAGE)" node
	$(NODE_TOOLS) python3 /node/test/kexec.py /image /keys

.PHONY: node-test-install
node-test-install: node-image ## Install a blank VM over the network and boot it, then try to break that.
	CGO_ENABLED=0 GOOS=linux go build -o "$(NODE_IMAGE)/crucible" ./cmd/crucible
	$(NODE_TOOLS) python3 /node/test/install.py /image /keys
	$(NODE_TOOLS) python3 /node/test/transfer.py /image /keys
	$(NODE_TOOLS) python3 /node/test/bootkey.py /image /keys
	$(NODE_TOOLS) python3 /node/test/attest.py /image /keys /image/crucible

.PHONY: node-addons
node-addons: kustomize ## Render Cilium, Multus, Whereabouts and CoreDNS for nodes into dist/node/addons (needs helm and network access).
	BAREMETAL=1 OUT="$(NODE_IMAGE)/addons" KUSTOMIZE=$(KUSTOMIZE) ./hack/seed-manifests.sh

# What to do to the cluster: CI runs each in a job of its own.
CLUSTER_TESTS ?= outages repairs powers replacements
# Whose DHCP and DNS the site has: crucible's own on a site server (servers), or
# a RouterOS router's (router).
CLUSTER_SITE ?= servers

.PHONY: node-test-cluster
node-test-cluster: node-image node-addons ## Make a Kubernetes cluster of four blank VMs, about 9 GB of memory (slow without KVM; needs the internet).
	CGO_ENABLED=0 GOOS=linux go build -o "$(NODE_IMAGE)/crucible" ./cmd/crucible
	CGO_ENABLED=0 GOOS=linux go build -o "$(NODE_IMAGE)/manager" ./cmd
	cat config/crd/bases/*.yaml >"$(NODE_IMAGE)/crds.yaml"
	$(NODE_TOOLS) python3 /node/test/cluster.py /image /keys $(CLUSTER_SITE) $(CLUSTER_TESTS)

# The release node-test-upgrade starts from: the patch of Kubernetes before
# the image's own, so the upgrade runs kubeadm.
UPGRADE_FROM = --build-arg KUBERNETES_VERSION=1.37.3 \
	--build-arg KUBELET_SHA256=2e70bce3577027e4c841a960cf357f6225995deb7e00a3b1a411723a820f36ae \
	--build-arg KUBEADM_SHA256=7c3088f320de24b5bbf14998b2e4c6f04bf723e6346d923c843a671c3eae8e44

.PHONY: node-test-upgrade
node-test-upgrade: node-tools node-addons ## Make a cluster of four node VMs on Kubernetes 1.37.3, upgrade it to the image's release with kexec and by reinstalling, stop at bad releases and go back (slow without KVM).
	mkdir -p "$(NODE_IMAGE)" "$(NODE_KEYS)"
	rm -rf "$(NODE_IMAGE)/next" "$(NODE_IMAGE)/broken" "$(NODE_IMAGE)/broken-kernel"
	$(NODE_BUILD) --target image $(UPGRADE_FROM) --build-arg RELEASE_VERSION=from -o type=local,dest="$(NODE_IMAGE)" node
	$(NODE_BUILD) --target image --build-arg RELEASE_VERSION=next -o type=local,dest="$(NODE_IMAGE)/next" node
	$(NODE_BUILD) --target image --build-arg RELEASE_VERSION=broken --build-arg TEST_BROKEN_KUBELET=1 \
		-o type=local,dest="$(NODE_IMAGE)/broken" node
	$(NODE_BUILD) --target image --build-arg RELEASE_VERSION=broken-kernel --build-arg TEST_BROKEN_KERNEL=1 \
		-o type=local,dest="$(NODE_IMAGE)/broken-kernel" node
	for release in . next broken broken-kernel; do $(NODE_TOOLS) sh /node/image/sign.sh /image/$$release /keys; done
	CGO_ENABLED=0 GOOS=linux go build -o "$(NODE_IMAGE)/crucible" ./cmd/crucible
	CGO_ENABLED=0 GOOS=linux go build -o "$(NODE_IMAGE)/manager" ./cmd
	cat config/crd/bases/*.yaml >"$(NODE_IMAGE)/crds.yaml"
	$(NODE_TOOLS) env CLUSTER_KUBERNETES=v1.37.3 python3 /node/test/cluster.py /image /keys $(CLUSTER_SITE) upgrades

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	go build -o bin/manager cmd/main.go

.PHONY: crucible
crucible: fmt vet ## Build the crucible CLI.
	go build -ldflags "-X main.version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)" -o bin/crucible ./cmd/crucible

.PHONY: docs-diagrams
docs-diagrams: ## Regenerate docs/img/*.drawio and their PNGs (needs the draw.io desktop app, or DRAWIO=<path>).
	python3 hack/diagrams/generate.py

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd/main.go

# Where images are built for: as many as there are for the ones that get
# pushed, and this machine's architecture for the others.
PLATFORMS ?= linux/amd64,linux/arm64
docker-build seed-image: PLATFORMS = linux/$(shell go env GOARCH)

# Compiled out here and not in the Dockerfiles, so Go's caches are used, and no
# Go image is needed.
.PHONY: image-binaries
image-binaries: ## Compile what the images carry into bin/<os>-<arch>, for PLATFORMS.
	@set -e; version="$(or $(VERSION),$(shell git describe --tags --always --dirty 2>/dev/null || echo dev))"; \
	for platform in $(subst $(comma), ,$(PLATFORMS)); do \
		export CGO_ENABLED=0 GOOS="$${platform%/*}" GOARCH="$${platform#*/}"; \
		echo "compiling for $$platform"; \
		go build -trimpath -o "bin/$$GOOS-$$GOARCH/manager" ./cmd; \
		go build -trimpath -ldflags "-X main.version=$$version" -o "bin/$$GOOS-$$GOARCH/crucible" ./cmd/crucible; \
	done

.PHONY: docker-build
docker-build: image-binaries ## Build docker image with the manager.
	$(CONTAINER_TOOL) build --platform $(PLATFORMS) -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}

# SEED_IMG is the seed image. SEED_MANIFESTS is the directory of what it
# carries: crucible-operator's install manifests (for IMG), argocd-agent's
# for each agent mode, and each provider's add-ons, rendered from the
# upstream charts hack/seed-manifests.sh pins.
SEED_IMG ?= crucible-seed:latest
SEED_MANIFESTS ?= dist/seed
.PHONY: seed-manifests
seed-manifests: manifests kustomize ## Render what the seed image carries into SEED_MANIFESTS (needs helm and network access).
	OUT=$(SEED_MANIFESTS) IMG=$(IMG) KUSTOMIZE=$(KUSTOMIZE) ./hack/seed-manifests.sh

.PHONY: seed-image
seed-image: image-binaries seed-manifests ## Build the seed image: the crucible CLI and SEED_MANIFESTS.
	$(CONTAINER_TOOL) build --platform $(PLATFORMS) -f Dockerfile.seed \
		--build-context manifests=$(SEED_MANIFESTS) -t ${SEED_IMG} .

# BuildKit in a container can build for several architectures, and keep a cache
# in a directory. It's Docker Hub's image, by digest, from Google's mirror.
BUILDKIT_IMAGE ?= mirror.gcr.io/moby/buildkit:buildx-stable-1@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
.PHONY: buildx-builder
buildx-builder:
	@$(CONTAINER_TOOL) buildx inspect crucible-builder >/dev/null 2>&1 || \
		$(CONTAINER_TOOL) buildx create --name crucible-builder --driver-opt image=$(BUILDKIT_IMAGE)

.PHONY: docker-buildx
docker-buildx: image-binaries buildx-builder ## Build and push the manager image for PLATFORMS.
	$(CONTAINER_TOOL) buildx build --builder crucible-builder --push --platform $(PLATFORMS) -t ${IMG} .

.PHONY: seed-buildx
seed-buildx: image-binaries seed-manifests buildx-builder ## Build and push the seed image for PLATFORMS.
	$(CONTAINER_TOOL) buildx build --builder crucible-builder --push --platform $(PLATFORMS) -f Dockerfile.seed \
		--build-context manifests=$(SEED_MANIFESTS) -t ${SEED_IMG} .

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
	"$(KUSTOMIZE)" build config/default > dist/install.yaml

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" apply -f -; else echo "No CRDs to install; skipping."; fi

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -; else echo "No CRDs to delete; skipping."; fi

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p "$(LOCALBIN)"

## Tool Binaries
KUBECTL ?= kubectl
KIND ?= kind
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint-custom-$(GOLANGCI_LINT_VERSION)
PROTOC_GEN_GO ?= $(LOCALBIN)/protoc-gen-go
PROTOC_GEN_GO_GRPC ?= $(LOCALBIN)/protoc-gen-go-grpc

## Tool Versions
KUSTOMIZE_VERSION ?= v5.8.1
CONTROLLER_TOOLS_VERSION ?= v0.22.0

#ENVTEST_VERSION is the controller-runtime version to use for setup-envtest, derived from go.mod
ENVTEST_VERSION ?= $(shell v='$(call gomodver,sigs.k8s.io/controller-runtime)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_VERSION manually (controller-runtime replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v")

#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell v='$(call gomodver,k8s.io/api)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_K8S_VERSION manually (k8s.io/api replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?[0-9]+\.([0-9]+).*/1.\1/')

GOLANGCI_LINT_VERSION ?= v2.15.0
PROTOC_GEN_GO_VERSION ?= $(call gomodver,google.golang.org/protobuf)
PROTOC_GEN_GO_GRPC_VERSION ?= v1.6.2
.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: setup-envtest
setup-envtest: envtest ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@"$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: protoc-gen-go
protoc-gen-go: $(PROTOC_GEN_GO)
$(PROTOC_GEN_GO): $(LOCALBIN)
	$(call go-install-tool,$(PROTOC_GEN_GO),google.golang.org/protobuf/cmd/protoc-gen-go,$(PROTOC_GEN_GO_VERSION))

.PHONY: protoc-gen-go-grpc
protoc-gen-go-grpc: $(PROTOC_GEN_GO_GRPC)
$(PROTOC_GEN_GO_GRPC): $(LOCALBIN)
	$(call go-install-tool,$(PROTOC_GEN_GO_GRPC),google.golang.org/grpc/cmd/protoc-gen-go-grpc,$(PROTOC_GEN_GO_GRPC_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Build golangci-lint with the plugins in .custom-gcl.yml if necessary.
# Only the directory's existence matters: its time changes with every tool
# that's added, which would build this again.
$(GOLANGCI_LINT): | $(LOCALBIN)
	$(call go-install-tool,$(LOCALBIN)/golangci-lint,github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))
	"$(LOCALBIN)/golangci-lint" custom --destination "$(LOCALBIN)" --name "$(notdir $(GOLANGCI_LINT))"

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)" ] && [ "$$(readlink -- "$(1)" 2>/dev/null)" = "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f "$(1)" ;\
GOBIN="$(LOCALBIN)" go install $${package} ;\
mv "$(LOCALBIN)/$$(basename "$(1)")" "$(1)-$(3)" ;\
} ;\
ln -sf "$$(realpath "$(1)-$(3)")" "$(1)"
endef

define gomodver
$(shell go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' $(1) 2>/dev/null)
endef

##@ Helm chart

# The chart's templates are regenerated from config/default by Kubebuilder's
# helm/v2-alpha plugin; Chart.yaml, values.yaml, NOTES.txt and _helpers.tpl
# are kept, so customise those (or config/).
KUBEBUILDER ?= kubebuilder

.PHONY: helm-chart
helm-chart: manifests kustomize ## Regenerate the Helm chart in dist/chart from config/default.
	mkdir -p dist
	$(KUSTOMIZE) build config/default > dist/chart-manifests.yaml
	$(KUBEBUILDER) edit --plugins=helm/v2-alpha --manifests=dist/chart-manifests.yaml

.PHONY: helm-lint
helm-lint: ## Lint the Helm chart and render it.
	$(HELM) lint $(HELM_CHART_DIR)
	$(HELM) template crucible $(HELM_CHART_DIR) --namespace crucible-system >/dev/null
	@# The hub's Identities name this ServiceAccount; the chart must keep it.
	$(HELM) template crucible $(HELM_CHART_DIR) --namespace crucible-system \
		| grep -q 'serviceAccountName: crucible-controller-manager'

# CHART_VERSION is the release's chart version: VERSION without its "v". Its
# appVersion is VERSION, the image tag it runs.
CHART_VERSION = $(patsubst v%,%,$(VERSION))
# CHART_REPO is the OCI repository releases push the chart to.
CHART_REPO ?= oci://ghcr.io/hyperspike/charts
CHART_PACKAGE = dist/crucible-$(CHART_VERSION).tgz

# Set HELM_SIGN_KEY (the key's name, email or ID), HELM_KEYRING (a binary
# secret keyring: `gpg --dearmor` an armored secret key export) and
# HELM_PASSPHRASE_FILE to sign the chart: helm package then writes the .prov
# next to the .tgz. Releases sign with the key whose public half is in KEYS.
HELM_SIGN_KEY ?=
HELM_KEYRING ?=
HELM_PASSPHRASE_FILE ?=
HELM_SIGN_FLAGS = $(if $(HELM_SIGN_KEY),--sign --key "$(HELM_SIGN_KEY)" --keyring "$(HELM_KEYRING)" $(if $(HELM_PASSPHRASE_FILE),--passphrase-file "$(HELM_PASSPHRASE_FILE)"))

# Packaging removes any .prov left from an earlier run, so an unsigned
# package never sits next to a stale signature.
.PHONY: helm-package
helm-package: ## Package the chart into dist/: make helm-package VERSION=v1.2.3 (signed when HELM_SIGN_KEY is set).
	@test -n "$(VERSION)" || { echo "VERSION is required, e.g. VERSION=v1.2.3"; exit 1; }
	@test -z "$(HELM_SIGN_KEY)" || test -n "$(HELM_KEYRING)" || { echo "HELM_KEYRING is required with HELM_SIGN_KEY"; exit 1; }
	@rm -f $(CHART_PACKAGE).prov
	$(HELM) package $(HELM_CHART_DIR) --version $(CHART_VERSION) --app-version $(VERSION) -d dist $(HELM_SIGN_FLAGS)

# HELM_VERIFY_KEYS holds the armored public keys a chart may be signed with.
# Helm reads only binary keyrings, so it's dearmored first.
HELM_VERIFY_KEYS ?= KEYS

.PHONY: helm-verify
helm-verify: ## Verify the packaged chart's .prov against the keys in HELM_VERIFY_KEYS: make helm-verify VERSION=v1.2.3
	@k=$$(mktemp) && trap 'rm -f "$$k"' EXIT && gpg --dearmor <$(HELM_VERIFY_KEYS) >"$$k" && \
		$(HELM) verify $(CHART_PACKAGE) --keyring "$$k"

# helm push sends the provenance file next to the chart, when there is one,
# as a layer of the chart's manifest.
.PHONY: helm-push
helm-push: ## Push the chart helm-package made to CHART_REPO, with its .prov (helm registry login first).
	@test -f $(CHART_PACKAGE) || { echo "$(CHART_PACKAGE) not found: run make helm-package VERSION=$(VERSION)"; exit 1; }
	$(HELM) push $(CHART_PACKAGE) $(CHART_REPO)

.PHONY: helm-registry-login
helm-registry-login: ## Log helm in to a registry: HELM_REGISTRY, HELM_REGISTRY_USER and HELM_REGISTRY_PASSWORD.
	@echo "$$HELM_REGISTRY_PASSWORD" | $(HELM) registry login $(HELM_REGISTRY) -u "$$HELM_REGISTRY_USER" --password-stdin

##@ Helm Deployment

## Helm binary to use for deploying the chart
HELM ?= helm
## Namespace to deploy the Helm release
HELM_NAMESPACE ?= crucible-system
## Name of the Helm release
HELM_RELEASE ?= crucible
## Path to the Helm chart directory
HELM_CHART_DIR ?= dist/chart
## Additional arguments to pass to helm commands
HELM_EXTRA_ARGS ?=

.PHONY: install-helm
install-helm: ## Install the latest version of Helm.
	@command -v $(HELM) >/dev/null 2>&1 || { \
		echo "Installing Helm..." && \
		curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-4 | bash; \
	}

.PHONY: helm-deploy
helm-deploy: install-helm ## Deploy manager to the K8s cluster via Helm. Specify an image with IMG.
	IMG="$(IMG)"; $(HELM) upgrade --install $(HELM_RELEASE) $(HELM_CHART_DIR) \
		--namespace $(HELM_NAMESPACE) \
		--create-namespace \
		--set manager.image.repository=$${IMG%:*} \
		--set manager.image.tag=$${IMG##*:} \
		--wait \
		--timeout 5m \
		$(HELM_EXTRA_ARGS)

.PHONY: helm-uninstall
helm-uninstall: ## Uninstall the Helm release from the K8s cluster.
	$(HELM) uninstall $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

.PHONY: helm-status
helm-status: ## Show Helm release status.
	$(HELM) status $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

.PHONY: helm-history
helm-history: ## Show Helm release history.
	$(HELM) history $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

.PHONY: helm-rollback
helm-rollback: ## Rollback to previous Helm release.
	$(HELM) rollback $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)
