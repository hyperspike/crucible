# Builds a node's unsigned kernel, root and hash tree. `make node-image`
# runs it, then signs the kernel.
#
# Nodes are x86_64. Everything that can be is cross-compiled on the build
# machine; only udevd, a C program with C libraries, is built under
# emulation where that machine isn't x86_64.
#
# The Rust project publishes its image on GHCR too. Alpine and Debian don't, so
# theirs are Docker Hub's from Google's mirror. Each digest is the same there
# as on Docker Hub.
ARG ALPINE=mirror.gcr.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ARG RUST=ghcr.io/rust-lang/rust:1-alpine3.24@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915
ARG DEBIAN=mirror.gcr.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG SEAWEEDFS=mirror.gcr.io/chrislusf/seaweedfs:4.53@sha256:ccad23e18639c8b98cee17e7100b95830a06077b56d8e5b006d6dcf8ec5e94a0

FROM --platform=$BUILDPLATFORM ${RUST} AS rust
# protoc, for the agent's API.
RUN apk add --no-cache musl-dev protobuf-dev && rustup target add x86_64-unknown-linux-musl && rustup component add clippy rustfmt
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates crates
# Docker reuses a layer for what's in its files, whatever their dates are. Cargo
# goes by the dates, and would take what it last built in the shared target
# directory, from another branch perhaps, for this source. So each build below
# touches the source first.
RUN printf '#!/bin/sh\nexec find /src/crates -type f -exec touch {} +\n' > /usr/local/bin/touch-source \
    && chmod +x /usr/local/bin/touch-source

FROM rust AS check
RUN apk add --no-cache swtpm
ENV CRUCIBLE_NEED_SWTPM=1
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    touch-source && cargo fmt --all --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked

FROM rust AS binaries
# On a machine that isn't x86_64, clang compiles the C in the TLS library
# against x86_64's headers. rust-lld and the target's own CRT objects then link
# a static musl binary.
#
# An x86_64 machine has a native toolchain, and there the linker setting would
# also cover proc macros, which are shared libraries: rust-lld alone doesn't
# find the C library they link.
RUN if [ "$(uname -m)" != x86_64 ]; then \
        apk add --no-cache clang llvm \
        && apk add --no-cache --root /x86_64 --initdb --arch x86_64 --no-scripts --keys-dir /usr/share/apk/keys/x86_64 \
            --repositories-file /etc/apk/repositories musl-dev linux-headers; \
    fi
ENV CC_x86_64_unknown_linux_musl=crucible-cc AR_x86_64_unknown_linux_musl=crucible-ar
RUN if [ "$(uname -m)" != x86_64 ]; then \
        printf '#!/bin/sh\nexec clang --target=x86_64-alpine-linux-musl --sysroot=/x86_64 "$@"\n' > /usr/local/bin/crucible-cc; \
        ln -s "$(command -v llvm-ar)" /usr/local/bin/crucible-ar; \
    else \
        ln -s "$(command -v cc)" /usr/local/bin/crucible-cc; \
        ln -s "$(command -v ar)" /usr/local/bin/crucible-ar; \
    fi; chmod +x /usr/local/bin/crucible-*
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    if [ "$(uname -m)" != x86_64 ]; then export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld; fi; \
    touch-source && cargo build --release --locked --target x86_64-unknown-linux-musl \
    && mkdir /out && cp target/x86_64-unknown-linux-musl/release/crucible-init \
                       target/x86_64-unknown-linux-musl/release/crucible-agent \
                       target/x86_64-unknown-linux-musl/release/crucible-var /out/ \
    && mkdir /installer && cp target/x86_64-unknown-linux-musl/release/crucible-installer /installer/ \
    && mkdir /test && cp target/x86_64-unknown-linux-musl/release/crucible-kexec-test /test/

# udevd, from upstream systemd without the rest of it.
FROM --platform=linux/amd64 ${ALPINE} AS udev
ARG SYSTEMD_VERSION=262.2
ARG SYSTEMD_SHA256=116432ee9dce9bfef4c7da7963c6de41899ab44197f2876ee99545707a5c7c1f
RUN apk add --no-cache build-base meson ninja gperf python3 py3-jinja2 bash coreutils \
    linux-headers libcap-dev libucontext-dev util-linux-dev
WORKDIR /build
ADD https://github.com/systemd/systemd/archive/refs/tags/v${SYSTEMD_VERSION}.tar.gz systemd.tar.gz
RUN echo "${SYSTEMD_SHA256}  systemd.tar.gz" | sha256sum -c - && tar xzf systemd.tar.gz --strip-components=1
RUN meson setup out --prefix=/usr --sysconfdir=/etc --localstatedir=/var --buildtype=release \
        --auto-features=disabled -Dmode=release -Dlibc=musl -Dlink-udev-shared=false \
        -Dsplit-bin=true -Dblkid=enabled -Dhwdb=true -Dtests=false -Dgshadow=false -Dutmp=false \
    && ninja -C out udevadm systemd-hwdb ata_id scsi_id \
        rules.d/50-udev-default.rules rules.d/60-persistent-storage.rules
# Only the rules and hardware data a server uses.
COPY image/collect.sh /
RUN set -eu; \
    install -D out/udevadm /udev/usr/bin/udevadm; \
    install -d /udev/usr/lib/systemd/network /udev/usr/lib/udev/rules.d /udev/usr/lib/udev/hwdb.d; \
    ln -s ../../bin/udevadm /udev/usr/lib/systemd/systemd-udevd; \
    install out/ata_id out/scsi_id /udev/usr/lib/udev/; \
    cp out/rules.d/50-udev-default.rules out/rules.d/60-persistent-storage.rules \
       rules.d/60-block.rules rules.d/60-infiniband.rules rules.d/60-serial.rules \
       rules.d/60-tpm2-id.rules rules.d/75-net-description.rules rules.d/80-net-setup-link.rules \
       /udev/usr/lib/udev/rules.d/; \
    cp network/99-default.link /udev/usr/lib/systemd/network/; \
    cp hwdb.d/20-OUI.hwdb hwdb.d/20-net-ifname.hwdb hwdb.d/20-pci-classes.hwdb \
       hwdb.d/20-pci-vendor-model.hwdb /udev/usr/lib/udev/hwdb.d/; \
    out/systemd-hwdb update --usr --strict --root=/udev; \
    rm -r /udev/usr/lib/udev/hwdb.d; \
    /collect.sh /udev out/udevadm /usr/lib/libblkid.so.1; \
    for f in out/ata_id out/scsi_id; do /collect.sh /tmp/unused "$f"; done; \
    cp -n /tmp/unused/usr/lib/* /udev/usr/lib/

# The programs kubelet and CSI drivers run on the host.
FROM --platform=linux/amd64 ${ALPINE} AS host-tools
RUN apk add --no-cache blkid ca-certificates-bundle coreutils e2fsprogs e2fsprogs-extra lsblk losetup mount \
    umount util-linux-misc xfsprogs xfsprogs-extra
COPY image/collect.sh /
RUN set -eu; \
    for p in blkid cp e2fsck fsck.ext4 fsck.xfs losetup lsblk mkfs.ext4 mkfs.xfs mount nsenter resize2fs umount \
             xfs_growfs; do \
        /collect.sh /tools "$(command -v $p)"; \
    done; \
    install -D -m 0644 /etc/ssl/certs/ca-certificates.crt /tools/etc/ssl/certs/ca-certificates.crt

# Upstream's kubelet is the one program here that isn't static or linked to
# musl. Nodes run that exact build, so they carry the glibc files it loads.
FROM --platform=linux/amd64 ${DEBIAN} AS glibc

# The container runtime and Kubernetes, from upstream's builds.
FROM --platform=$BUILDPLATFORM ${ALPINE} AS kubernetes
ARG CRIO_VERSION=1.37.5
ARG CRIO_SHA256=6066bcf180d052e1d6a568fa2e5f32c0122449daf7b253e60afd1541898e9f39
ARG KUBERNETES_VERSION=1.37.4
ARG KUBELET_SHA256=a5ff029af81e589483737d40bf1e1a755bdee0cc84eebddcb270999cfbe209cf
ARG KUBEADM_SHA256=f1f1220ac7efed54cae24a273207986317677c086f45c0ef95e4359b20bd7acd
# etcdutl restores a snapshot of etcd (docs/self-managed.md, "Restoring"): the
# version that kubeadm runs, which is static.
ARG ETCD_VERSION=3.7.0
ARG ETCD_SHA256=b05cb07f5686dab8f9cdab89986b44f0dd24aaf5c627176aff325e21fa56f9f0
WORKDIR /build
ADD https://storage.googleapis.com/cri-o/artifacts/cri-o.amd64.v${CRIO_VERSION}.tar.gz cri-o.tar.gz
ADD https://dl.k8s.io/release/v${KUBERNETES_VERSION}/bin/linux/amd64/kubelet kubelet
ADD https://dl.k8s.io/release/v${KUBERNETES_VERSION}/bin/linux/amd64/kubeadm kubeadm
ADD https://github.com/etcd-io/etcd/releases/download/v${ETCD_VERSION}/etcd-v${ETCD_VERSION}-linux-amd64.tar.gz etcd.tar.gz
RUN set -eu; \
    printf '%s  %s\n' "$CRIO_SHA256" cri-o.tar.gz "$KUBELET_SHA256" kubelet "$KUBEADM_SHA256" kubeadm \
        "$ETCD_SHA256" etcd.tar.gz | sha256sum -c -; \
    tar xzf cri-o.tar.gz; \
    tar xzf etcd.tar.gz --strip-components=1 "etcd-v${ETCD_VERSION}-linux-amd64/etcdutl"; \
    mkdir -p /out/usr/bin /out/usr/lib/cni; \
    install -m 0755 kubelet kubeadm etcdutl cri-o/bin/crio cri-o/bin/crun cri-o/bin/conmonrs cri-o/bin/pinns /out/usr/bin/; \
    cd cri-o/cni-plugins; \
    install -m 0755 bandwidth bridge host-device host-local ipvlan loopback macvlan sbr static tuning vlan \
        /out/usr/lib/cni/; \
    echo "$KUBERNETES_VERSION" > /kubernetes-version

# The root: read-only, with a dm-verity hash tree beside it.
FROM --platform=$BUILDPLATFORM ${ALPINE} AS root
RUN apk add --no-cache erofs-utils cryptsetup pax-utils
WORKDIR /build
COPY image/rootfs root
COPY --from=udev /udev/usr root/usr
COPY --from=host-tools /tools/ root/
COPY --from=kubernetes /out/usr root/usr
COPY --from=glibc /usr/lib64/ld-linux-x86-64.so.2 root/usr/lib64/
COPY --from=glibc /usr/lib/x86_64-linux-gnu/libc.so.6 /usr/lib/x86_64-linux-gnu/libpthread.so.0 \
    /usr/lib/x86_64-linux-gnu/libresolv.so.2 root/usr/lib/x86_64-linux-gnu/
COPY --from=binaries /out/ root/usr/bin/
# The release's version is in its root, so two releases never have the same
# root, and so the same partitions' UUIDs. TEST_BROKEN_KUBELET and
# TEST_BROKEN_KERNEL are only for node/test/cluster.py's bad releases. The
# first's kubelet is cp, which exits at once whatever kubelet is given; the
# second's kernel looks for a PID 1 that isn't there, and panics. Nothing else
# may set them.
ARG RELEASE_VERSION=dev TEST_BROKEN_KUBELET= TEST_BROKEN_KERNEL=
# The hash tree has no superblock and no salt; crates/init/src/verity.rs
# says why. Times and UUID are fixed, so the same files make the same hash.
RUN set -eu; \
    case "$RELEASE_VERSION" in *[!A-Za-z0-9._+-]*|"") echo "bad RELEASE_VERSION"; exit 1;; esac; \
    install -D -m 0644 /dev/null root/usr/lib/crucible/release; echo "$RELEASE_VERSION" > root/usr/lib/crucible/release; \
    if [ -n "$TEST_BROKEN_KUBELET" ]; then cp root/usr/bin/cp root/usr/bin/kubelet; fi; \
    cd root; \
    mkdir -p dev proc sys run tmp var usr/lib/modules usr/libexec/kubernetes/kubelet-plugins/volume/exec; \
    ln -s usr/bin bin; ln -s usr/bin sbin; ln -s bin usr/sbin; ln -s usr/lib lib; ln -s usr/lib64 lib64; \
    ln -s ld-musl-x86_64.so.1 usr/lib/libc.musl-x86_64.so.1; \
    : "a program whose loader or library is missing fails only when it runs"; \
    scanelf -qRBF '%i#F' usr | sort -u | while read -r f; do test -e ".$f" || { echo "no loader $f"; exit 1; }; done; \
    scanelf -qRBF '%n#F' usr | tr , '\n' | sort -u | while read -r f; do \
        test -e "usr/lib/$f" || test -e "usr/lib/x86_64-linux-gnu/$f" || test -e "usr/lib64/$f" \
            || { echo "no library $f"; exit 1; }; \
    done; \
    cd ..; mkdir /out; \
    mkfs.erofs --quiet --all-root -T0 -U 00000000-0000-0000-0000-000000000000 -zlz4hc /out/root.erofs root; \
    blocks=$(($(stat -c %s /out/root.erofs) / 4096)); \
    veritysetup format --no-superblock --salt=- --hash=sha256 --data-block-size=4096 \
        --hash-block-size=4096 /out/root.erofs /out/root.verity | tee verity.txt; \
    hash=$(awk '/^Root hash:/ {print $3}' verity.txt); \
    test ${#hash} = 64; \
    echo "$hash" > /out/root.hash; \
    broken=; if [ -n "$TEST_BROKEN_KERNEL" ]; then broken="rdinit=/test-broken-kernel "; fi; \
    echo "console=tty0 console=ttyS0,115200 panic=10 ${broken}crucible.verity=$blocks:$hash" > /out/cmdline

# The kernel's objects, without the command line and initramfs, so a new
# root only relinks it.
FROM --platform=$BUILDPLATFORM ${ALPINE} AS kernel-objects
ARG LINUX_VERSION=6.18.68
ARG LINUX_SHA256=9d7f704852de64d324b3583de3c639762895dfb4a00ef788a7109ac6591e340b
RUN apk add --no-cache bash bison clang gcc lld llvm flex make perl python3 musl-dev linux-headers \
    elfutils-dev openssl-dev zstd diffutils findutils coreutils pahole xz
WORKDIR /linux
ADD https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${LINUX_VERSION}.tar.xz /tmp/linux.tar.xz
RUN echo "${LINUX_SHA256}  /tmp/linux.tar.xz" | sha256sum -c - && tar xJf /tmp/linux.tar.xz --strip-components=1
# INITRAMFS_FORCE is only offered where the architecture calls its built-in
# command line CMDLINE_FORCE. On x86 that's CMDLINE_OVERRIDE. If this stops
# matching, check-config.sh fails.
RUN sed -i 's/depends on CMDLINE_EXTEND || CMDLINE_FORCE$/& || CMDLINE_OVERRIDE/' usr/Kconfig
# LLVM cross-compiles with no separate toolchain.
ENV ARCH=x86_64 LLVM=1 KBUILD_BUILD_TIMESTAMP=@0 KBUILD_BUILD_USER=crucible KBUILD_BUILD_HOST=crucible
COPY image/kernel.config image/check-config.sh /config/
RUN make -s x86_64_defconfig \
    && scripts/kconfig/merge_config.sh -m .config /config/kernel.config >/dev/null \
    && make -s olddefconfig && /config/check-config.sh /config/kernel.config .config
RUN make -s -j"$(nproc)" bzImage

FROM kernel-objects AS kernel
COPY --from=binaries /out/crucible-init /build/crucible-init
COPY --from=root /out/cmdline /build/cmdline
COPY image/initramfs.list /build/
RUN set -eu; \
    scripts/config --set-str CMDLINE "$(cat /build/cmdline)" --set-str INITRAMFS_SOURCE /build/initramfs.list \
        --enable INITRAMFS_COMPRESSION_NONE; \
    make -s olddefconfig; \
    grep -qF "CONFIG_CMDLINE=\"$(cat /build/cmdline)\"" .config; \
    make -s -j"$(nproc)" bzImage; \
    install -D arch/x86/boot/bzImage /out/kernel.efi; \
    cp .config /out/kernel.config

# The installer: the same kernel with another initramfs and command line. It
# carries the hashes of this release's root and kernel, and installs no other.
FROM kernel AS installer-kernel
COPY --from=binaries /installer/crucible-installer /build/
COPY image/installer.list image/kernel-digest.py /build/
RUN set -eu; \
    install="$(sed 's/.*crucible.verity=//' /build/cmdline):$(python3 /build/kernel-digest.py /out/kernel.efi)"; \
    scripts/config --set-str INITRAMFS_SOURCE /build/installer.list \
        --set-str CMDLINE "console=tty0 console=ttyS0,115200 panic=10 crucible.install=$install"; \
    make -s olddefconfig; \
    grep -qF "crucible.install=$install" .config; \
    make -s -j"$(nproc)" bzImage; \
    install -D arch/x86/boot/bzImage /installer/installer.efi; \
    mkdir -p /release; echo "$install" > /release/install

# release.json: what the operator is given to roll this release out
# (docs/self-managed.md, "What a release is"). The same values as the
# installer's crucible.install=, so a person copies them rather than types
# them. A stage of its own, so a new version string rebuilds nothing else.
FROM --platform=$BUILDPLATFORM ${ALPINE} AS release
ARG RELEASE_VERSION=dev
COPY --from=installer-kernel /release/install /build/install
COPY --from=kubernetes /kubernetes-version /build/kubernetes-version
RUN set -eu; \
    case "$RELEASE_VERSION" in *[!A-Za-z0-9._+-]*|"") echo "bad RELEASE_VERSION"; exit 1;; esac; \
    IFS=: read -r blocks root kernel < /build/install; \
    kubernetes=$(cat /build/kubernetes-version); \
    for v in "$root" "$kernel"; do test ${#v} = 64; done; \
    mkdir /out; \
    printf '{"version":"%s","kubernetes":"%s","blocks":%d,"root":"%s","kernel":"%s"}\n' \
        "$RELEASE_VERSION" "$kubernetes" "$blocks" "$root" "$kernel" > /out/release.json

# A node's kernel with another PID 1, for test/kexec.py. It isn't part of the
# image.
FROM kernel-objects AS kexec-test-kernel
COPY --from=binaries /test/crucible-kexec-test /build/crucible-init
COPY image/initramfs.list /build/
RUN set -eu; \
    scripts/config --set-str CMDLINE "console=ttyS0,115200 panic=10" \
        --set-str INITRAMFS_SOURCE /build/initramfs.list --enable INITRAMFS_COMPRESSION_NONE; \
    make -s olddefconfig; \
    make -s -j"$(nproc)" bzImage; \
    install -D arch/x86/boot/bzImage /out/kexec-test.efi

FROM scratch AS kexec-test
COPY --from=kexec-test-kernel /out/ /

FROM scratch AS image
COPY --from=root /out/ /
COPY --from=kernel /out/ /
COPY --from=installer-kernel /installer/ /
COPY --from=release /out/ /

# What takes long and rarely changes, for `make node-cache`.
FROM scratch AS slow
COPY --from=kernel-objects /linux/System.map /
COPY --from=udev /udev/usr/bin/udevadm /

# MikroTik's Cloud Hosted Router, an x86 VM, for the cluster test through a
# router. Its free licence is enough for DHCP and DNS.
FROM --platform=$BUILDPLATFORM ${DEBIAN} AS routeros
ARG ROUTEROS_VERSION=7.25.3
ARG ROUTEROS_SHA256=ef2a64816834a4b178a7e21e2976377b3dd5c79dff4cba9d2e3deb3b0518b1d5
ADD https://download.mikrotik.com/routeros/${ROUTEROS_VERSION}/chr-${ROUTEROS_VERSION}.img.zip /chr.zip
RUN echo "$ROUTEROS_SHA256  /chr.zip" | sha256sum -c - && apt-get update && apt-get install -y --no-install-recommends unzip \
    && unzip -p /chr.zip "chr-${ROUTEROS_VERSION}.img" >/chr.img

# SeaweedFS, whose one static binary is all of it. MinIO no longer publishes images.
FROM ${SEAWEEDFS} AS seaweedfs

# What signs the kernel, makes a disk of the image and boots it in a VM.
FROM ${DEBIAN} AS tools
RUN apt-get update && apt-get install -y --no-install-recommends \
        bird2 dosfstools e2fsprogs gdisk iproute2 iptables mtools openssl ovmf python3 python3-virt-firmware \
        qemu-system-x86 sbsigntool swtpm tpm2-tools \
    && rm -rf /var/lib/apt/lists/*
# For the cluster test.
ARG TARGETARCH KUBERNETES_VERSION=1.37.4
ARG KUBECTL_SHA256_amd64=dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8
ARG KUBECTL_SHA256_arm64=266da77a984d697e61062c7e37ddfee81b95804913ea7e564a9188a04784d871
ADD --chmod=0755 https://dl.k8s.io/release/v${KUBERNETES_VERSION}/bin/linux/${TARGETARCH}/kubectl /usr/local/bin/
RUN eval "echo \"\$KUBECTL_SHA256_$TARGETARCH  /usr/local/bin/kubectl\"" | sha256sum -c -
COPY --from=routeros /chr.img /usr/local/share/routeros/
# The S3 store the cluster test sends snapshots of etcd to, as `make test-s3` uses.
COPY --from=seaweedfs /usr/bin/weed /usr/local/bin/
