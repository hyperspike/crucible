//! crucible-installer: installs a node from the network.
//!
//! It's the one program of the installer's initramfs. crucible-init runs it
//! once, then reboots into the node if it succeeded and into another try if
//! it didn't.
//!
//! The root and the kernel are checked against the installer's own signed
//! command line, and the machine config against the site's signature
//! (crates/trust). The disk isn't touched before they are, and a disk with this
//! machine's node on it only if the site's server orders it (existing.rs). The config has no
//! secrets in it, so whoever asks for it gets it.

mod boot;
mod dhcp;
mod disk;
mod existing;
mod fat;
mod kernel;
mod layout;
mod release;
mod verity;

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::process::ExitCode;
use std::thread::sleep;
use std::time::{Duration, Instant};

use crucible_attest::{Facts, Orders};
use crucible_boot_key::{Held, held};
use crucible_config::{Cidr, Interface, Machine, Network};
use crucible_tpm::Tpm;
use dhcp::Lease;
use disk::{Disk, Holds};
use existing::{Followed, Node};
use fat::Notes;
use layout::{Contents, Target};
use release::Release;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// How long to look for a boot server. A switch port can take most of a
/// minute before it passes traffic.
const FIND: Duration = Duration::from_secs(120);
/// Where the root is kept until it's checked. A tmpfs.
const ROOT: &str = "/run/root.erofs";
const INSTALLER: &str = "/images/installer.efi";

nix::ioctl_read_bad!(block_size, 0x1268, libc::c_int);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log(&format!("not installed: {e}"));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let release = Release::from_cmdline(&fs::read_to_string("/proc/cmdline")?)?;
    let server = Server::find()?;
    let mut tpm = Tpm::open()?;
    let id = crucible_trust::machine_id(&mut tpm)?;
    log(&format!("this is machine {id}"));
    let held = held(&mut tpm)?;

    // A node that could start, if the OS is whole: there's a /var, and this
    // TPM has its key. Anything else is installed without asking, because
    // there's nothing of this machine's to lose.
    let mut node = None;
    let mut facts = Facts::new(crucible_net::bring_up()?.iter().map(mac).collect());
    if let Some(disk) = existing::find()? {
        let mut target = open(&disk)?;
        if !matches!(held, Held::Nothing) && target.has_var()? {
            let found = Node::read(&disk, &mut target)?;
            existing::report(&disk, &found);
            facts.damaged = found.damage.is_some();
            node = Some(found);
        }
    }
    if matches!(held, Held::Nothing) {
        // A disk from another machine, or from this one before it got another
        // TPM. The site can give this TPM its key (docs/node-trust.md).
        facts.recovery_record = recovery_record().unwrap_or_else(|e| {
            log(&format!("can't look for another machine's /var: {e}"));
            None
        });
    }

    let asked = ask(&server, &mut tpm, &id, &facts);
    let (mut followed, mut resets) = (Followed::default(), false);
    if let Some(node) = node {
        let reason = match &asked {
            Ok(site) => node.reason(&site.orders),
            Err(e) => {
                log(&format!("can't ask the site what to do: {e}"));
                None
            }
        };
        let Some(reason) = reason else {
            boot::set(&node.esp)?;
            boot::node_next()?;
            log("left the node as it is: the site has no new orders for it");
            return Ok(());
        };
        log(&format!("installing over the node, because {reason}"));
        followed = node.followed();
        resets = asked.as_ref().is_ok_and(|site| node.resets(&site.orders));
    }
    let site = asked?;
    let order = followed.and(&site.orders).note();
    let notes = Notes { config: &site.config, order: order.as_bytes(), reset: if resets { b"1" } else { b"" } };
    install(&release, &server, &site.machine, notes, &held)
}

/// What the site says about this machine.
struct Site {
    /// The signed machine config, and what's in it.
    config: Vec<u8>,
    machine: Machine,
    orders: Orders,
}

fn ask(server: &Server, tpm: &mut Tpm, id: &str, facts: &Facts) -> Result<Site> {
    // A machine nobody knows has no config yet, so this comes first. One that
    // has a config can be installed without, if the server takes no
    // announcements.
    let announced = crucible_attest::announce(&server.base, tpm, facts, log);
    match &announced {
        Ok(_) => log("announced this machine to the site"),
        Err(e) => log(&format!("can't announce this machine: {e}")),
    }
    let config = server.get_small(&format!("machines/{id}.json"), 1 << 20)?;
    // Not recorded in the TPM: the node does that once the config is in place.
    // If the power went before that, a node that's kept would refuse its own.
    let json = crucible_trust::verify(&config, tpm).map_err(|e| format!("refusing the machine config: {e}"))?;
    let machine = Machine::parse(&json).map_err(|e| format!("the machine config isn't valid: {e}"))?;
    // The config says whose orders count. Whoever answers on this network may
    // not be the site's server.
    let orders = match (announced, &machine.secrets) {
        (Ok(announced), Some(secrets)) => announced.orders(&secrets.key).unwrap_or_else(|e| {
            log(&format!("not following the server's orders: {e}"));
            Orders::default()
        }),
        _ => Orders::default(),
    };
    Ok(Site { config, machine, orders })
}

fn install(release: &Release, server: &Server, machine: &Machine, notes: Notes, held: &Held) -> Result<()> {
    if matches!(held, Held::Wrapped(_)) && machine.boot_key.is_none() {
        return Err(
            "this node needs a key server to open its /var, and the machine config names none in bootKey".into()
        );
    }
    let mut out = BufWriter::new(File::create(ROOT)?);
    let tree = verity::copy(release, &mut server.get("images/root.erofs")?, &mut out)?;
    out.into_inner()?;
    let kernel = server.get_small("images/kernel.signed.efi", 256 << 20)?;
    kernel::check(&kernel, &release.kernel)?;
    log("fetched and checked the release");

    // Every disk has had the download's time to appear by now.
    let disks = disk::find()?;
    let disk = disk::pick(&disks, &machine.install_disk)?;
    // The node never makes a second /var, so don't give it a disk that has
    // none.
    if disk.holds == Holds::Nothing && !matches!(held, Held::Nothing) {
        return Err("this machine's TPM has the key of a node's /var, but no disk has that node; to start over, \
                    clear the TPM in the firmware's setup"
            .into());
    }
    let mut target = open(disk)?;
    log(&format!(
        "installing {} on {} ({} {}){}",
        machine.hostname,
        disk.path.display(),
        disk.model,
        disk.serial,
        if target.has_var()? { ", keeping its /var" } else { "" }
    ));
    let contents = Contents { root: &mut BufReader::new(File::open(ROOT)?), tree: &tree, kernel: &kernel, notes };
    let esp = target.install(release, contents)?;
    boot::set(&esp)?;
    log("installed");
    Ok(())
}

fn open(disk: &Disk) -> Result<Target> {
    let mut block = 0;
    // SAFETY: the file is open for the call, and block is the int it fills.
    unsafe { block_size(File::open(&disk.path)?.as_raw_fd(), &mut block)? };
    Target::open(&disk.path, disk.size, u32::try_from(block)?, disk.holds)
}

/// The recovery record of the one disk that has a node's /var.
fn recovery_record() -> Result<Option<Vec<u8>>> {
    let mut found = None;
    for disk in disk::find()?.iter().filter(|d| d.holds == Holds::Node) {
        let Some(record) = open(disk)?.recovery_record()? else { continue };
        log(&format!("{} has another machine's /var", disk.path.display()));
        if found.replace(record).is_some() {
            return Err("two disks have one".into());
        }
    }
    Ok(found)
}

/// The boot server, on the network it was found on.
struct Server {
    base: String,
    agent: ureq::Agent,
}

impl Server {
    fn find() -> Result<Self> {
        let deadline = Instant::now() + FIND;
        while Instant::now() < deadline {
            for nic in crucible_net::bring_up()? {
                let lease = match dhcp::ask(&nic) {
                    Ok(Some(lease)) => lease,
                    Ok(None) => continue,
                    Err(e) => {
                        log(&format!("{}: {e}", nic.name));
                        continue;
                    }
                };
                let mac = mac(&nic);
                log(&format!("{} ({mac}) is {}/{}, boot server {}", nic.name, lease.address, lease.prefix, lease.url));
                return Self::new(nic.name, mac, &lease);
            }
            sleep(Duration::from_secs(1));
        }
        Err("no network has both an address for this machine and a boot server".into())
    }

    fn new(name: String, mac: String, lease: &Lease) -> Result<Self> {
        let base = base(&lease.url)?.to_string();
        let interface = Interface {
            name,
            mac,
            addresses: vec![Cidr { address: IpAddr::V4(lease.address), prefix: lease.prefix }],
            gateway: lease.gateway.map(IpAddr::V4),
            mtu: None,
        };
        crucible_net::configure(&Network { interfaces: vec![interface], nameservers: Vec::new() })?;
        let agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_recv_response(Some(Duration::from_secs(30)))
            .timeout_recv_body(Some(Duration::from_secs(15 * 60)))
            .max_redirects(0)
            .build()
            .into();
        Ok(Self { base, agent })
    }

    fn get(&self, path: &str) -> Result<impl Read + use<>> {
        let response = self.agent.get(format!("{}/{path}", self.base)).call().map_err(|e| format!("{path}: {e}"))?;
        // Off, a redirect would be an ordinary answer.
        if response.status() != 200 {
            return Err(format!("{path}: {}", response.status()).into());
        }
        Ok(response.into_body().into_reader())
    }

    fn get_small(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.get(path)?.take(limit + 1).read_to_end(&mut out).map_err(|e| format!("{path}: {e}"))?;
        if out.len() as u64 > limit {
            return Err(format!("{path} is larger than {limit} bytes").into());
        }
        Ok(out)
    }
}

fn mac(nic: &crucible_net::Nic) -> String {
    nic.mac.map(|b| format!("{b:02x}")).join(":")
}

/// The server's root, from where it serves this installer.
fn base(url: &str) -> Result<&str> {
    let base = url.strip_suffix(INSTALLER).filter(|b| b.starts_with("http://") && b.len() > 7);
    base.ok_or_else(|| format!("{url:?} isn't a crucible boot server").into())
}

fn log(msg: &str) {
    println!("{msg}");
    for line in msg.lines() {
        // Without /dev/kmsg there's still the console.
        if let Ok(mut f) = File::options().write(true).open("/dev/kmsg") {
            let _ = f.write_all(format!("<5>crucible-installer: {line}\n").as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_is_where_the_installer_came_from() {
        assert_eq!(base("http://10.9.0.2:8080/images/installer.efi").unwrap(), "http://10.9.0.2:8080");
        for bad in ["", "/images/installer.efi", "http:///images/installer.efi", "http://10.9.0.2/ipxe.efi"] {
            assert!(base(bad).is_err(), "{bad}");
        }
    }
}
