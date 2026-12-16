//! The services a node runs. The list is compiled in: changing it is a new
//! image, like any other change to a node.

pub enum Kind {
    /// Runs for as long as the node does, and is restarted when it exits.
    Daemon,
    /// Runs until it succeeds once.
    Oneshot,
}

pub struct Service {
    pub name: &'static str,
    pub argv: &'static [&'static str],
    pub kind: Kind,
    /// The service starts once all of these paths exist.
    pub after: &'static [&'static str],
}

/// The agent creates this once it has configured the node.
const CONFIGURED: &str = "/run/crucible/configured";

/// In start order. They're stopped in reverse.
pub const SERVICES: &[Service] = &[
    // First, so a node whose other services fail can still be reached.
    Service { name: "agent", argv: &["/usr/bin/crucible-agent"], kind: Kind::Daemon, after: &[] },
    Service { name: "udevd", argv: &["/usr/lib/systemd/systemd-udevd"], kind: Kind::Daemon, after: &[] },
    // Devices found before udevd ran had no rules applied, so their events
    // are replayed. An event sent before udevd listens would be lost, and
    // this socket appears when it does.
    Service {
        name: "udev-trigger",
        argv: &["/usr/bin/udevadm", "trigger", "--type=all", "--action=add", "--settle"],
        kind: Kind::Oneshot,
        after: &["/run/udev/control"],
    },
    // Both wait for the agent to have built /etc and set up the network.
    Service { name: "crio", argv: &["/usr/bin/crio"], kind: Kind::Daemon, after: &[CONFIGURED] },
    // kubeadm writes kubelet's config the first time, and then waits for
    // kubelet to run. After a reboot the config is already there.
    Service {
        name: "kubelet",
        argv: &[
            "/usr/bin/kubelet",
            "--config=/var/lib/kubelet/config.yaml",
            "--bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf",
            "--kubeconfig=/etc/kubernetes/kubelet.conf",
        ],
        kind: Kind::Daemon,
        after: &[CONFIGURED, "/run/crio/crio.sock", "/var/lib/kubelet/config.yaml"],
    },
];
