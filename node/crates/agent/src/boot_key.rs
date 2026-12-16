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
use crucible_tpm::{Secret, Tpm};
use nix::mount::{MsFlags, mount, umount};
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
    fn load(machine: &str) -> Result<Option<Self>> {
        let state: Self = match fs::read(STATE) {
            Ok(json) => serde_json::from_slice(&json).map_err(|e| format!("{STATE}: {e}"))?,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{STATE}: {e}").into()),
        };
        Ok(Some(state).filter(|s| s.machine == machine))
    }

    fn save(&self) -> Result<()> {
        host::write(Path::new(STATE), serde_json::to_vec(self)?, 0o600)
    }

    fn key(&self) -> Result<BootKey> {
        BootKey::new(Secret(STANDARD.decode(&self.key)?))
    }
}

/// Refuses a config that would leave this node without a way to open /var.
pub fn can_take(tpm: &mut Tpm, machine: &Machine) -> Result<()> {
    if matches!(held(tpm)?, Held::Wrapped(_)) && machine.boot_key.is_none() {
        return Err("this node needs a key server to open /var, and it names none; \
                    set bootKey.required to false first"
            .into());
    }
    Ok(())
}

/// Puts the machine config on the EFI system partition too, if it names a key
/// server.
pub fn copy_config() -> Result<()> {
    let signed = match fs::read(config::PATH) {
        Ok(signed) => signed,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let checked = crucible_trust::verify(&signed, &mut Tpm::open()?).and_then(|json| Machine::parse(&json));
    // One that isn't valid is reported when it's loaded.
    if !checked.is_ok_and(|machine| machine.boot_key.is_some()) {
        return Ok(());
    }
    if on_esp(MsFlags::MS_RDONLY, copy::read)?.first() != Some(&signed) {
        on_esp(MsFlags::empty(), |esp| copy::write(esp, &signed))?;
    }
    Ok(())
}

/// Makes the TPM and the servers what the config asks for.
pub fn keep(machine: &Machine) -> Result<()> {
    let mut tpm = Tpm::open()?;
    let Some(wanted) = &machine.boot_key else { return Ok(()) };
    if !wanted.required {
        if matches!(held(&mut tpm)?, Held::Wrapped(_)) {
            let disk = disk_key(&mut tpm)?;
            release(&mut tpm, &disk)?;
            log("the TPM alone opens /var again");
        }
        return match fs::remove_file(STATE) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
            _ => on_esp(MsFlags::empty(), copy::remove),
        };
    }

    let id = crucible_trust::machine_id(&mut tpm)?;
    let mut state = match State::load(&id)? {
        Some(state) => state,
        None => {
            let state =
                State { machine: id, key: STANDARD.encode(&BootKey::generate()?.secret().0), given: Vec::new() };
            // Before any server has it: a server keeps every key it's given,
            // and only a few.
            state.save()?;
            state
        }
    };
    let key = state.key()?;
    for server in &wanted.servers {
        if state.given.contains(&server.key) {
            continue;
        }
        match give(server, &key) {
            Ok(()) => {
                state.given.push(server.key.clone());
                state.save()?;
                log(&format!("{} has this node's boot key", server.url));
            }
            Err(e) => log(&format!("{} doesn't have this node's boot key: {e}", server.url)),
        }
    }
    if let Held::Plain(disk) = held(&mut tpm)? {
        if !wanted.servers.iter().any(|s| state.given.contains(&s.key)) {
            return Err("no server has the boot key, so /var still opens without one".into());
        }
        // Read back from the disk, as the next boot will.
        let signed = fs::read(config::PATH)?;
        if on_esp(MsFlags::MS_RDONLY, copy::read)?.first() != Some(&signed) {
            return Err("the machine config's copy isn't on the EFI system partition".into());
        }
        require(&mut tpm, &disk, &key)?;
        log("from now on it takes a key server to open /var");
    }
    Ok(())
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

fn give(server: &Secrets, key: &BootKey) -> Result<()> {
    crucible_attest::give_boot_key(&server.url, &server.key, key.secret(), SERVER, log)
}

fn on_esp<T>(how: MsFlags, action: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    let at = Path::new("/run/crucible/esp");
    fs::create_dir_all(at)?;
    let device = esp()?;
    let flags = how | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some(&device), at, Some("vfat"), flags, None::<&str>)
        .map_err(|e| format!("mount {}: {e}", device.display()))?;
    let result = action(at);
    umount(at)?;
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
