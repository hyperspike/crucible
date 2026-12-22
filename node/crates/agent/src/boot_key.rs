//! Turns the need for a key server on and off, and keeps the servers supplied
//! (docs/node-trust.md, "A key from the network").
//!
//! The boot key is kept on /var too. Whoever can read it there has the disk
//! open already, and it lets the node give it to another server without asking
//! the first.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crucible_boot_key::{BootKey, Held, copy, held, release, require};
use crucible_config::{self as config, Machine, Secrets};
use crucible_tpm::{Secret, Tpm, WRAPPED_VAR_KEY};
use nix::mount::{MntFlags, MsFlags, mount, umount, umount2};
use serde::{Deserialize, Serialize};

use crate::{Result, host, log, recovery};

/// A server that's down mustn't hold the node up for long.
const SERVER: Duration = Duration::from_secs(5);
const STATE: &str = "/var/lib/crucible/boot-key.json";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct State {
    /// The servers know a key by its machine, so a disk that moved to another
    /// one needs a new key.
    machine: String,
    key: String,
    /// The public keys of the servers that said they have it.
    given: Vec<String>,
}

impl State {
    /// None if there's none for this machine, or none that can be read.
    fn load(machine: &str) -> Result<Option<Self>> {
        let json = match fs::read(STATE) {
            Ok(json) => json,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{STATE}: {e}").into()),
        };
        match serde_json::from_slice::<Self>(&json).map_err(Into::into).and_then(|s| s.key().map(|_| s)) {
            Ok(state) => Ok(Some(state).filter(|s| s.machine == machine)),
            Err(e) => {
                log(&format!("{STATE} is damaged: {e}"));
                Ok(None)
            }
        }
    }

    fn new(machine: String, key: &BootKey, given: Vec<String>) -> Self {
        Self { machine, key: STANDARD.encode(&key.secret().0), given }
    }

    /// The state that goes with what the TPM holds.
    fn load_or_restore(machine: String, held: &Held, servers: &[Secrets]) -> Result<Self> {
        let state = Self::load(&machine)?;
        let Held::Wrapped(wrapped) = held else {
            if let Some(state) = state {
                return Ok(state);
            }
            let state = Self::new(machine, &BootKey::generate()?, Vec::new());
            // Before any server has it: a server keeps every key it's given,
            // and only a few.
            state.save()?;
            return Ok(state);
        };
        let id = wrapped.boot_key_id();
        if let Some(state) = state
            && state.key()?.id() == id
        {
            return Ok(state);
        }
        // A new one would be no use: it isn't what the TPM's is wrapped with.
        for server in servers {
            match crucible_attest::fetch_boot_key(&server.url, &server.key, &id, SERVER, log) {
                Ok(key) => {
                    let state = Self::new(machine, &BootKey::new(key)?, vec![server.key.clone()]);
                    state.save()?;
                    log(&format!("got this node's boot key back from {}", server.url));
                    return Ok(state);
                }
                Err(e) => log(&format!("{} didn't give back boot key {id}: {e}", server.url)),
            }
        }
        Err(format!("boot key {id} isn't on /var, and no server gave it back").into())
    }

    fn save(&self) -> Result<()> {
        host::write(Path::new(STATE), serde_json::to_vec(self)?, 0o600)
    }

    fn key(&self) -> Result<BootKey> {
        BootKey::new(Secret(STANDARD.decode(&self.key)?))
    }

    fn is_with(&self, servers: &[Secrets]) -> bool {
        servers.iter().any(|s| self.given.contains(&s.key))
    }
}

/// Refuses a config that would leave this node without a way to open /var.
pub fn can_take(tpm: &mut Tpm, signed: &[u8], machine: &Machine) -> Result<()> {
    let Held::Wrapped(wrapped) = held(tpm)? else { return Ok(()) };
    let id = wrapped.boot_key_id();
    let Some(boot_key) = &machine.boot_key else {
        return Err("this node needs a key server to open /var, and it names none; \
                    set bootKey.required to false first"
            .into());
    };
    // crucible-var leaves the config that it opened /var with there. Its servers
    // may not answer again, so don't ask them.
    if on_esp(MsFlags::MS_RDONLY, |esp| copy::is_current(esp, signed))? {
        return Ok(());
    }
    let state = State::load(&crucible_trust::machine_id(tpm)?)?;
    // /var may not know of every server that has the key. This node is online
    // already, or /var wouldn't be open.
    let has_it = |s: &Secrets| crucible_attest::fetch_boot_key(&s.url, &s.key, &id, SERVER, log).is_ok();
    if !state.is_some_and(|s| s.is_with(&boot_key.servers)) && !boot_key.servers.iter().any(has_it) {
        return Err("none of its key servers has this node's boot key; \
                    keep one that has it until the new ones do"
            .into());
    }
    Ok(())
}

/// Puts the machine config on the EFI system partition too, if this node needs
/// a key server or is going to.
pub fn copy_config() -> Result<()> {
    let signed = match fs::read(config::PATH) {
        Ok(signed) => signed,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let mut tpm = Tpm::open()?;
    let checked = crucible_trust::verify(&signed, &mut tpm).and_then(|json| Machine::parse(&json));
    // One that isn't valid is reported when it's loaded.
    let Some(boot_key) = checked.ok().and_then(|machine| machine.boot_key) else { return Ok(()) };
    if !boot_key.required && !matches!(held(&mut tpm)?, Held::Wrapped(_)) {
        return Ok(());
    }
    if !on_esp(MsFlags::MS_RDONLY, |esp| copy::is_current(esp, &signed))? {
        on_esp(MsFlags::empty(), |esp| copy::write(esp, &signed, |c| crucible_trust::verify(c, &mut tpm).is_ok()))?;
    }
    Ok(())
}

/// Makes the TPM and the servers what the config asks for. `recoverable` says
/// that the disk has the record for the site's recovery key.
pub fn keep(machine: &Machine, recoverable: bool) -> Result<()> {
    let mut tpm = Tpm::open()?;
    let Some(wanted) = &machine.boot_key else { return Ok(()) };
    let id = crucible_trust::machine_id(&mut tpm)?;
    let held = held(&mut tpm)?;
    if !wanted.required {
        return turn_off(&mut tpm, id, &held, &wanted.servers);
    }

    let mut state = State::load_or_restore(id, &held, &wanted.servers)?;
    let key = state.key()?;
    for server in &wanted.servers {
        if state.given.contains(&server.key) {
            continue;
        }
        match crucible_attest::give_boot_key(&server.url, &server.key, key.secret(), SERVER, log) {
            Ok(()) => {
                state.given.push(server.key.clone());
                state.save()?;
                log(&format!("{} has this node's boot key", server.url));
            }
            Err(e) => log(&format!("{} doesn't have this node's boot key: {e}", server.url)),
        }
    }
    if let Held::Plain(disk) = &held {
        can_require(state.is_with(&wanted.servers), recoverable)?;
        // Read back from the disk, as the next boot will.
        let signed = fs::read(config::PATH)?;
        if !on_esp(MsFlags::MS_RDONLY, |esp| copy::is_current(esp, &signed))? {
            return Err("the machine config's copies aren't on the EFI system partition".into());
        }
        require(&mut tpm, disk, &key)?;
        log("from now on it takes a key server to open /var");
    }
    Ok(())
}

/// Whether it's safe to need a server from now on.
fn can_require(given: bool, recoverable: bool) -> Result<()> {
    if !given {
        return Err("no server has the boot key, so /var still opens without one".into());
    }
    // It's the only way in if the servers are lost.
    if !recoverable {
        return Err("the recovery key can't open /var yet, so /var still opens without a server".into());
    }
    Ok(())
}

fn turn_off(tpm: &mut Tpm, machine: String, held: &Held, servers: &[Secrets]) -> Result<()> {
    if let Held::Wrapped(wrapped) = held {
        let disk = wrapped.open(&State::load_or_restore(machine, held, servers)?.key()?)?;
        release(tpm, &disk)?;
        log("the TPM alone opens /var again");
    } else {
        // The power may have gone before this was deleted.
        tpm.delete(WRAPPED_VAR_KEY)?;
    }
    match fs::remove_file(STATE) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    if on_esp(MsFlags::MS_RDONLY, copy::read)?.is_empty() { Ok(()) } else { on_esp(MsFlags::empty(), copy::remove) }
}

/// The key of the /var that's open.
pub fn disk_key(tpm: &mut Tpm) -> Result<Secret> {
    match held(tpm)? {
        Held::Plain(key) => Ok(key),
        Held::Wrapped(wrapped) => {
            let machine = crucible_trust::machine_id(tpm)?;
            wrapped.open(&State::load(&machine)?.ok_or("this node's boot key isn't on /var")?.key()?)
        }
        Held::Nothing => Err("the TPM has no key for /var".into()),
    }
}

/// Mounts the EFI system partition only while `action` runs, with the kernel's
/// own FAT driver. One at a time: they share the mount point.
///
/// The mount point is a private mount of its own, so the ESP's mount isn't
/// copied into the namespaces the container runtime makes as pods start. A
/// copy there that's busy makes the unmount here fail, which left the ESP
/// mounted, and every mount after that failed: a node that had just kexeced
/// into a new release couldn't read its kernel, and said it didn't run it.
pub(crate) fn on_esp<T>(how: MsFlags, action: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    static MOUNTED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
    let mut private = MOUNTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let at = Path::new("/run/crucible/esp");
    if !*private {
        fs::create_dir_all(at)?;
        // A mount left by an agent that died here goes first.
        let _ = umount2(at, MntFlags::MNT_DETACH);
        mount(Some(at), at, None::<&str>, MsFlags::MS_BIND, None::<&str>)
            .map_err(|e| format!("bind {}: {e}", at.display()))?;
        mount(None::<&str>, at, None::<&str>, MsFlags::MS_PRIVATE, None::<&str>)
            .map_err(|e| format!("make {} private: {e}", at.display()))?;
        *private = true;
    }
    let device = esp()?;
    let flags = how | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some(&device), at, Some("vfat"), flags, None::<&str>)
        .map_err(|e| format!("mount {}: {e}", device.display()))?;
    let result = action(at);
    if let Err(e) = umount(at) {
        // Detached, it goes once nothing uses it, and the next mount works.
        umount2(at, MntFlags::MNT_DETACH).map_err(|d| format!("unmount the ESP: {e}, and detach it: {d}"))?;
    }
    result
}

/// The EFI system partition of the disk that /var is on.
fn esp() -> Result<PathBuf> {
    let var = recovery::partition()?;
    let sys = fs::canonicalize(Path::new("/sys/class/block").join(var.file_name().ok_or("/var has no name")?))?;
    for entry in fs::read_dir(sys.parent().ok_or("/var's partition has no disk")?)? {
        let entry = entry?;
        let uevent = fs::read_to_string(entry.path().join("uevent")).unwrap_or_default();
        if uevent.lines().any(|l| l == "PARTNAME=crucible-esp") {
            return Ok(Path::new("/dev").join(entry.file_name()));
        }
    }
    Err("the disk has no EFI system partition".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_is_needed_only_if_there_are_two_ways_in() {
        assert!(can_require(true, true).is_ok());
        assert!(can_require(true, false).unwrap_err().to_string().contains("recovery key"));
        assert!(can_require(false, true).is_err());
    }
}
