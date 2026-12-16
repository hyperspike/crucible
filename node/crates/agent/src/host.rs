//! Prepares the host for the container runtime and kubelet: /etc, the
//! hostname, sysctls and the CNI plugins.

use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;

use nix::mount::{MsFlags, mount};
use nix::unistd::sethostname;

use crate::Result;
use crucible_config::Machine;

/// crucible-init starts CRI-O, and then kubelet, once this exists.
pub const CONFIGURED: &str = "/run/crucible/configured";

/// Where /etc/kubernetes is kept.
const KUBERNETES: &str = "/var/lib/crucible/kubernetes";
const MACHINE_ID: &str = "/var/lib/crucible/machine-id";

const SYSCTLS: &[(&str, &str)] = &[("net/ipv4/ip_forward", "1"), ("net/ipv6/conf/all/forwarding", "1")];

pub fn prepare(machine: &Machine) -> Result<()> {
    sethostname(&machine.hostname)?;
    for (key, value) in SYSCTLS {
        fs::write(Path::new("/proc/sys").join(key), value).map_err(|e| format!("sysctl {key}: {e}"))?;
    }
    build_etc(machine)?;
    install_cni(Path::new("/usr/lib/cni"), Path::new("/var/lib/cni/bin"))
}

/// Replaces /etc, which is read-only, with a tmpfs: the image's /etc plus
/// what is this node's own. It's filled before it's moved into place, so
/// nothing ever sees it half made.
fn build_etc(machine: &Machine) -> Result<()> {
    let new = Path::new("/run/crucible/etc");
    fs::create_dir_all(new)?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    // Not shared: a shared mount can't be moved.
    mount(Some("tmpfs"), new, Some("tmpfs"), flags, Some("mode=0755"))?;
    mount(None::<&str>, new, None::<&str>, MsFlags::MS_PRIVATE, None::<&str>)?;
    copy_tree(Path::new("/etc"), new)?;

    let host = &machine.hostname;
    write(&new.join("hostname"), format!("{host}\n"), 0o644)?;
    write(&new.join("hosts"), format!("127.0.0.1 localhost\n::1 localhost\n127.0.1.1 {host}\n"), 0o644)?;
    let nameservers: String = machine.network.nameservers.iter().map(|n| format!("nameserver {n}\n")).collect();
    write(&new.join("resolv.conf"), nameservers, 0o644)?;
    write(&new.join("machine-id"), machine_id()?, 0o444)?;
    // The CNI config is never kept: each plugin writes its own when it runs.
    fs::create_dir_all(new.join("cni/net.d"))?;

    // kubeadm's certificates and kubeconfigs have to survive a reboot.
    let kubernetes = new.join("kubernetes");
    fs::create_dir_all(KUBERNETES)?;
    fs::create_dir_all(&kubernetes)?;
    mount(Some(KUBERNETES), &kubernetes, None::<&str>, MsFlags::MS_BIND, None::<&str>)?;

    mount(Some(new), "/etc", None::<&str>, MsFlags::MS_BIND | MsFlags::MS_REC, None::<&str>)?;
    mount(None::<&str>, "/etc", None::<&str>, MsFlags::MS_SHARED | MsFlags::MS_REC, None::<&str>)?;
    Ok(())
}

/// The machine ID, made the first time a node boots and kept from then on.
fn machine_id() -> Result<String> {
    match fs::read_to_string(MACHINE_ID) {
        Ok(id) => return Ok(id),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let uuid = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let id = format!("{}\n", uuid.trim().replace('-', ""));
    write(Path::new(MACHINE_ID), &id, 0o444)?;
    Ok(id)
}

/// Copies the image's CNI plugins to where Multus, Cilium and CRI-O look,
/// which has to be writable. Each is renamed into place, because kubelet
/// may be running the old one.
fn install_cni(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        let temporary = to.join(format!(".{}.new", name.to_string_lossy()));
        fs::copy(entry.path(), &temporary)?;
        fs::rename(&temporary, to.join(name))?;
    }
    Ok(())
}

/// Writes a file whole or not at all, with its mode from the start, so a
/// secret is never readable for a moment.
pub fn write(path: &Path, contents: impl AsRef<[u8]>, mode: u32) -> Result<()> {
    let name = path.file_name().ok_or("no file name")?.to_string_lossy();
    let temporary = path.with_file_name(format!(".{name}.new"));
    let _ = fs::remove_file(&temporary);
    let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&temporary)?;
    file.write_all(contents.as_ref())?;
    file.set_permissions(Permissions::from_mode(mode))?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    // So that it's still there after a power cut.
    Ok(fs::File::open(path.parent().ok_or("no directory")?)?.sync_all()?)
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type()?;
        if kind.is_dir() {
            fs::create_dir_all(&target)?;
            copy_tree(&source, &target)?;
        } else if kind.is_symlink() {
            symlink(fs::read_link(&source)?, &target)?;
        } else {
            fs::copy(&source, &target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_replace_and_set_the_mode() {
        let dir = std::env::temp_dir().join(format!("crucible-host-{}", std::process::id()));
        fs::create_dir_all(dir.join("a/b")).unwrap();
        let file = dir.join("a/b/secret");
        write(&file, "one", 0o600).unwrap();
        write(&file, "two", 0o600).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        symlink("b/secret", dir.join("a/link")).unwrap();

        fs::create_dir(dir.join("copy")).unwrap();
        copy_tree(&dir.join("a"), &dir.join("copy")).unwrap();
        assert_eq!(fs::read_to_string(dir.join("copy/link")).unwrap(), "two");
        assert_eq!(fs::read_dir(dir.join("copy/b")).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
