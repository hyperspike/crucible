//! crucible-agent: the only way into a crucible node.
//!
//! It turns the machine config into a running node: it names and configures
//! the network, prepares /etc and the CNI plugins, and runs kubeadm once.
//! The gRPC API comes later; see docs/self-managed.md.

mod host;
mod kubeadm;

use std::fs;
use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

use crucible_config::{self as config, Machine};
use crucible_init_api::{SOCKET, ServiceStatus, status};
use crucible_tpm::Tpm;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const CRIO: &str = "/run/crio/crio.sock";

fn main() {
    // Interfaces get their first names, and disks theirs, from udev's rules.
    wait("devices", || services().is_ok_and(|s| s.iter().any(|s| s.name == "udev-trigger" && s.state == "done")));
    log(&format!("devices are ready: {} disks by partition", partitions()));

    // What a machine config has to name.
    match Tpm::open().and_then(|mut tpm| crucible_trust::machine_id(&mut tpm)) {
        Ok(id) => log(&format!("this is machine {id}")),
        Err(e) => log(&format!("can't tell which machine this is: {e}")),
    }
    match config::adopt(Path::new(config::NEW), Path::new(config::PATH), |signed| {
        crucible_trust::verify(signed, &mut Tpm::open()?).and_then(|json| Machine::parse(&json)).map(|_| ())
    }) {
        Ok(true) => log("took a newer machine config"),
        Ok(false) => {}
        Err(e) => log(&format!("refusing the newer machine config: {e}")),
    }
    let machine = load();
    if !Path::new(host::CONFIGURED).exists() {
        retry("configure the network", || crucible_net::configure(&machine.network));
        retry("prepare the host", || host::prepare(&machine));
        retry("say the node is configured", || host::write(Path::new(host::CONFIGURED), "", 0o644));
        log(&format!("{} is configured", machine.hostname));
    }
    // Its socket outlives a CRI-O that crashed, so only a connection counts.
    wait("CRI-O", || UnixStream::connect(CRIO).is_ok());
    if !kubeadm::is_done() {
        retry("bootstrap", || kubeadm::bootstrap(&machine.kubeadm));
    }
    watch();
}

/// Reads the machine config, waiting for one that isn't there yet or isn't
/// valid.
fn load() -> Machine {
    let mut last = String::new();
    loop {
        let problem = match fs::read(config::PATH) {
            // Checked at every boot, not only when it's installed.
            Ok(signed) => match Tpm::open()
                .and_then(|mut tpm| crucible_trust::accept(&signed, &mut tpm))
                .map_err(|e| format!("refusing {}: {e}", config::PATH))
                .and_then(|json| Machine::parse(&json).map_err(|e| format!("{} isn't valid: {e}", config::PATH)))
            {
                Ok(machine) => return machine,
                Err(e) => e,
            },
            Err(e) if e.kind() == ErrorKind::NotFound => format!("no machine config at {}", config::PATH),
            Err(e) => format!("{}: {e}", config::PATH),
        };
        if problem != last {
            log(&problem);
            last = problem;
        }
        sleep(Duration::from_secs(2));
    }
}

/// Reports in the kernel log whenever the services' health changes.
fn watch() {
    let mut last = String::new();
    loop {
        let report = match services() {
            Ok(services) => describe(&services),
            Err(e) => format!("can't reach crucible-init: {e}"),
        };
        if report != last {
            log(&report);
            last = report;
        }
        sleep(Duration::from_secs(1));
    }
}

fn services() -> std::io::Result<Vec<ServiceStatus>> {
    status(Path::new(SOCKET))
}

fn describe(services: &[ServiceStatus]) -> String {
    let pending: Vec<String> = services
        .iter()
        .filter(|s| !matches!(s.state.as_str(), "running" | "done"))
        .map(|s| format!("{} is {}", s.name, s.state))
        .collect();
    if pending.is_empty() {
        format!("node is up: {} services", services.len())
    } else {
        format!("node is not up: {}", pending.join(", "))
    }
}

/// How many partitions udev has named, which shows its rules have run.
fn partitions() -> usize {
    fs::read_dir("/dev/disk/by-partuuid").map_or(0, |d| d.count())
}

fn wait(what: &str, ready: impl Fn() -> bool) {
    let mut tries = 0u32;
    while !ready() {
        tries += 1;
        if tries.is_multiple_of(150) {
            log(&format!("still waiting for {what}"));
        }
        sleep(Duration::from_millis(200));
    }
}

/// Tries until it works, because there's nobody on the node to run it again.
fn retry(what: &str, mut action: impl FnMut() -> Result<()>) {
    let mut delay = Duration::from_secs(2);
    while let Err(e) = action() {
        log(&format!("{what}: {e}"));
        sleep(delay);
        delay = (delay * 2).min(Duration::from_secs(60));
    }
}

fn log(msg: &str) {
    println!("{msg}");
    // One record a line: the kernel log has no multi-line records.
    for line in msg.lines() {
        if let Err(e) = fs::write("/dev/kmsg", format!("<6>crucible-agent: {line}\n")) {
            eprintln!("write to the kernel log: {e}");
        }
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
        assert_eq!(describe(&[service("running"), service("starting")]), "node is not up: udevd is starting");
    }
}
