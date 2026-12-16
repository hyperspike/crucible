//! crucible-installer: installs a node from the network.
//!
//! It's the one program of the installer's initramfs. crucible-init runs it
//! once, then reboots into the node if it succeeded and into another try if
//! it didn't.
//!
//! The root and the kernel are checked against the installer's own signed
//! command line, and the disk isn't touched before they are. Nothing checks
//! the disk rule and the machine config yet: they will be signed with the
//! site's key, and the machine will prove who it is first
//! (docs/self-managed.md, "Machine identity").

mod boot;
mod dhcp;
mod disk;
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

use crucible_config::{Cidr, Interface, Network};
use dhcp::Lease;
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

    let mut out = BufWriter::new(File::create(ROOT)?);
    let tree = verity::copy(&release, &mut server.get("images/root.erofs")?, &mut out)?;
    out.into_inner()?;
    let kernel = server.get_small("images/kernel.signed.efi", 256 << 20)?;
    kernel::check(&kernel, &release.kernel)?;
    log("fetched and checked the release");

    let rule = serde_json::from_slice(&server.get_small(&server.machine("disk.json"), 1 << 16)?)
        .map_err(|e| format!("disk.json: {e}"))?;
    // Every disk has had the download's time to appear by now.
    let disks = disk::find()?;
    let disk = disk::pick(&disks, &rule)?;
    let mut block = 0;
    // SAFETY: the file is open for the call, and block is the int it fills.
    unsafe { block_size(File::open(&disk.path)?.as_raw_fd(), &mut block)? };
    let mut target = Target::open(&disk.path, disk.size, u32::try_from(block)?, disk.holds)?;
    // The config is only opaque bytes here. The node reads it.
    let config = match target.needs_config()? {
        true => Some(server.get_small(&server.machine("machine.json"), 1 << 20)?),
        false => None,
    };
    log(&format!(
        "{} on {} ({} {})",
        if config.is_some() { "installing" } else { "reinstalling, and keeping /var," },
        disk.path.display(),
        disk.model,
        disk.serial
    ));
    let root = &mut BufReader::new(File::open(ROOT)?);
    let esp = target.install(&release, Contents { root, tree: &tree, kernel: &kernel, config: config.as_deref() })?;
    boot::set(&esp)?;
    log("installed");
    Ok(())
}

/// The boot server, on the network it was found on.
struct Server {
    base: String,
    mac: String,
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
                let mac = nic.mac.map(|b| format!("{b:02x}")).join(":");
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
            mac: mac.clone(),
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
        Ok(Self { base, mac, agent })
    }

    fn machine(&self, file: &str) -> String {
        format!("machines/{}/{file}", self.mac)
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
