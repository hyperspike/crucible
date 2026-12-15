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
    /// The service starts once this path exists.
    pub after: Option<&'static str>,
}

/// In start order. They're stopped in reverse.
pub const SERVICES: &[Service] = &[
    // First, so a node whose other services fail can still be reached.
    Service { name: "agent", argv: &["/usr/bin/crucible-agent"], kind: Kind::Daemon, after: None },
    Service { name: "udevd", argv: &["/usr/lib/systemd/systemd-udevd"], kind: Kind::Daemon, after: None },
    // Devices found before udevd ran had no rules applied, so their events
    // are replayed. An event sent before udevd listens would be lost, and
    // this socket appears when it does.
    Service {
        name: "udev-trigger",
        argv: &["/usr/bin/udevadm", "trigger", "--type=all", "--action=add", "--settle"],
        kind: Kind::Oneshot,
        after: Some("/run/udev/control"),
    },
];
