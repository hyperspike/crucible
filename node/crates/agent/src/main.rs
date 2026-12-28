//! crucible-agent: the only way into a crucible node.
//!
//! It turns the machine config into a running node: it names and configures
//! the network, prepares /etc and the CNI plugins, and runs kubeadm once.
//! Then it serves its gRPC API (api), and follows the operator's orders.

mod api;
mod api_proxy;
mod backup;
mod boot_key;
mod ca;
mod certs;
mod debug;
mod etcd;
mod handover;
mod host;
mod identity;
mod images;
mod kubeadm;
mod orders;
mod recovery;
mod restore;
mod revocation;
mod upgrade;

use std::fs;
use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crucible_attest::{NewCluster, Want};
use crucible_config::{self as config, Action, JOIN_TOKEN, Machine, Secrets};
use crucible_init_api::{Request, SOCKET, ServiceStatus, call, status};
use crucible_tpm::Tpm;
use crucible_trust::Attesting;
use handover::Keys;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// How long to go on trying to join with one token.
const TOKEN_LIFE: Duration = Duration::from_secs(30 * 60);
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
        let mut tpm = Tpm::open()?;
        let json = crucible_trust::verify(signed, &mut tpm)?;
        boot_key::can_take(&mut tpm, signed, &Machine::parse(&json)?)
    }) {
        Ok(true) => log("took a newer machine config"),
        Ok(false) => {}
        Err(e) => log(&format!("refusing the newer machine config: {e}")),
    }
    // Before the TPM is told of the config: after that it refuses the copy of
    // the last one, and a node that needs a key server couldn't open /var.
    retry("copy the machine config to where it can be read before /var", boot_key::copy_config);
    let machine = load();
    // /var is open either way, so a node without it still starts.
    let recoverable = match recovery::keep(machine.recovery_key.as_deref()) {
        Ok(done) => {
            done.iter().for_each(|done| log(done));
            machine.recovery_key.is_some()
        }
        Err(e) => {
            log(&format!("the recovery key may not open /var, trying again at the next boot: {e}"));
            false
        }
    };
    if !Path::new(host::CONFIGURED).exists() {
        retry("configure the network", || crucible_net::configure(&machine.network));
        retry("prepare the host", || host::prepare(&machine));
        // It attests, so it has to come before that's closed.
        if let Err(e) = boot_key::keep(&machine, recoverable) {
            log(&format!("the boot key isn't what the machine config asks for, trying again at the next boot: {e}"));
        }
        // The rest of the node starts after this, pods included.
        if kubeadm::is_done() || machine.secrets.is_none() {
            retry("give up attesting", || crucible_trust::close(&mut Tpm::open()?));
        } else {
            retry("hold kubelet back", kubeadm::hold_kubelet);
        }
        retry("say the node is configured", || host::write(Path::new(host::CONFIGURED), "", 0o644));
        log(&format!("{} is configured", machine.hostname));
    }
    // kubelet and kubeadm may need it, and it ends with the agent.
    let mut servers = None;
    retry("listen for the API server's clients", || {
        servers = api_proxy::start(&machine)?;
        Ok(())
    });
    // Its socket outlives a CRI-O that crashed, so only a connection counts.
    wait("CRI-O", || UnixStream::connect(CRIO).is_ok());
    if !kubeadm::is_done() {
        match &machine.secrets {
            Some(from) => join_with_secrets(&machine, from),
            None => retry("bootstrap", || kubeadm::bootstrap(&machine, &machine.kubeadm.config, &Keys::new())),
        }
    }
    retry("listen for new control-plane nodes", handover::start);
    let control_plane = machine.kubeadm.action.is_first() || machine.kubeadm.control_plane;
    retry("serve the agent's API", || api::start(&machine, control_plane));
    if control_plane {
        retry("sign the agents' certificates", || identity::start_signer(machine.hostname.clone()));
    }
    if let Some(servers) = servers {
        retry("keep up with the cluster's API servers", || api_proxy::learn(servers.clone()));
        let mac = machine.primary_mac();
        retry("listen for orders", || {
            let backup = backup::Setup {
                recovery_key: machine.recovery_key.clone(),
                servers: machine.backup_servers.iter().map(|s| (s.url.clone(), s.key.clone())).collect(),
            };
            let upgrades = upgrade::Setup { url: machine.secrets.as_ref().map(|s| s.url.clone()), control_plane };
            orders::start(&machine.hostname, machine.wipe, control_plane, mac.clone(), backup, upgrades)
        });
    }
    watch();
}

/// Reboots the node if it has attested already, as it could never again.
fn can_attest() -> Result<()> {
    match crucible_trust::attesting(&mut Tpm::open()?)? {
        Attesting::Open => Ok(()),
        Attesting::Closed => reboot("the node can't attest again until it's reset"),
        // A reset wouldn't change that.
        Attesting::Foreign => Err("something else has measured into the PCR kept for the site".into()),
    }
}

/// Gets the node's secrets, and bootstraps it with them. The node can attest
/// only until it has them, so if they're lost or stop working it starts again
/// from a reset. It has never been in the cluster, so it runs nothing that
/// would miss it.
fn join_with_secrets(machine: &Machine, from: &Secrets) {
    let mut config = String::new();
    let mut ca = None;
    let mut machine_ca = None;
    let mut keys = Keys::new();
    if machine.kubeadm.action == Action::Restore {
        // Before the token, as for a control-plane node that joins.
        retry("get the snapshot to restore the cluster from, from the seed", || {
            can_attest()?;
            keys = restore::fetch(machine, from)?;
            ca = Some(ca::Ca::from_keys(&keys)?);
            machine_ca = ca::Ca::machine_from_keys(&keys);
            Ok(())
        });
    } else if machine.kubeadm.admin.is_some() {
        retry("make the cluster's CAs", || {
            ca = Some(ca::load_or_make()?);
            machine_ca = Some(ca::load_or_make_machine()?);
            Ok(())
        });
        if machine.recovery_key.is_none() {
            log("there's no recoveryKey: if this machine's TPM is lost, so is its copy of the cluster's CA key");
        }
    }
    if machine.kubeadm.control_plane {
        // Before the token, which is good for an hour only.
        retry("get the cluster's keys from a control-plane node", || {
            can_attest()?;
            keys = handover::fetch(machine)?;
            Ok(())
        });
    }
    retry("get the join token", || {
        can_attest()?;
        let cluster = match (&ca, &machine.kubeadm.admin) {
            (Some(ca), Some(admin)) => {
                let (admin, now) = (STANDARD.decode(admin)?, SystemTime::now());
                Some(NewCluster {
                    ca: ca.certificate.clone(),
                    admin: ca.admin(&admin, now)?,
                    machine_ca: machine_ca.as_ref().map(|m| m.certificate.clone()),
                    node_admin: machine_ca.as_ref().map(|m| m.node_admin(&admin, now)).transpose()?,
                })
            }
            _ => None,
        };
        let secrets = crucible_attest::fetch(&from.url, &from.key, &[Want::JoinToken], cluster.as_ref(), log)?;
        let token = secrets.join_token.ok_or("there's no join token in the answer")?;
        config = machine.kubeadm.config.replace(JOIN_TOKEN, &token);
        Ok(())
    });
    retry("give up attesting", || crucible_trust::close(&mut Tpm::open()?));
    log("attested, and got the join token");
    if let Some(ca) = &ca {
        keys.insert("ca.crt".into(), ca.certificate.clone());
        keys.insert("ca.key".into(), ca.key.to_string());
    }
    if let Some(ca) = &machine_ca {
        keys.insert(ca::MACHINE_CA_CERTIFICATE.into(), ca.certificate.clone());
        keys.insert(ca::MACHINE_CA_KEY.into(), ca.key.to_string());
    }
    let deadline = Instant::now() + TOKEN_LIFE;
    retry("bootstrap", || {
        let result = kubeadm::bootstrap(machine, &config, &keys);
        if let Err(e) = &result
            && Instant::now() > deadline
        {
            reboot(&format!("it can't join with the token it got: {e}"));
        }
        result
    });
}

fn reboot(why: &str) -> ! {
    log(&format!("rebooting: {why}"));
    loop {
        if let Err(e) = call(Path::new(SOCKET), &Request::Reboot) {
            log(&format!("ask crucible-init to reboot: {e}"));
        }
        sleep(Duration::from_secs(60));
    }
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
