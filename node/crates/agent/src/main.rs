//! crucible-agent: the only way into a crucible node.
//!
//! So far it is a stub. It watches crucible-init's services and reports in
//! the kernel log when the node is up, which is what the boot test waits
//! for. The machine config, kubeadm and the gRPC API come next; see
//! docs/self-managed.md.

use std::fs;
use std::io;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

use crucible_init_api::{SOCKET, ServiceStatus, status};

fn main() {
    let mut last = None;
    loop {
        let report = match status(Path::new(SOCKET)) {
            Ok(services) => describe(&services),
            Err(e) => format!("can't reach crucible-init: {e}"),
        };
        if last.as_ref() != Some(&report) {
            println!("{report}");
            log(&report);
            last = Some(report);
        }
        sleep(Duration::from_secs(1));
    }
}

fn describe(services: &[ServiceStatus]) -> String {
    let pending: Vec<String> = services
        .iter()
        .filter(|s| !matches!(s.state.as_str(), "running" | "done"))
        .map(|s| format!("{} is {}", s.name, s.state))
        .collect();
    if pending.is_empty() {
        format!("node is up: {} services, {} disks by partition", services.len(), disks())
    } else {
        format!("node is starting: {}", pending.join(", "))
    }
}

/// How many partitions udev has named, which shows its rules have run.
fn disks() -> usize {
    fs::read_dir("/dev/disk/by-partuuid").map_or(0, |d| d.count())
}

fn log(msg: &str) {
    let sent: io::Result<()> = fs::write("/dev/kmsg", format!("<6>crucible-agent: {msg}\n"));
    if let Err(e) = sent {
        eprintln!("write to the kernel log: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(state: &str) -> ServiceStatus {
        ServiceStatus { name: "udevd".into(), state: state.into(), pid: None, restarts: 0 }
    }

    #[test]
    fn up_only_when_every_service_is() {
        assert!(describe(&[service("running"), service("done")]).starts_with("node is up"));
        assert_eq!(describe(&[service("running"), service("backoff")]), "node is starting: udevd is backoff");
    }
}
