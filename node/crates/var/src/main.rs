//! crucible-var: makes and opens a node's encrypted /var.
//!
//!     crucible-var <partition of /var> <EFI system partition>
//!
//! crucible-init runs it before anything on /var is read, and mounts the
//! device whose path it prints. If it fails, the node doesn't start.
//!
//! Two things take more than the TPM, and then this goes online (online.rs): a
//! disk from another machine, and a node that's set to need a key server.
//!
//! The disk's key is kept in the TPM (crates/tpm), not on the disk, and nothing
//! the disk says is believed: the cipher and the layout are fixed here. So a
//! /var that was swapped, edited or never encrypted decrypts to noise, and
//! mounting it fails. The start of the partition has a mark, and the key sealed
//! to the site's recovery key (crates/recovery), which this never reads.

mod online;
mod reset;

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use crucible_boot_key::{Held, copy, held};
use crucible_dm::Access;
use crucible_tpm::{Secret, Tpm, VAR_KEY, wipe};
use nix::mount::{MsFlags, mount, umount};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The two halves of an AES-256 XTS key.
const KEY: usize = 64;
/// Space before the encrypted data.
const HEADER: u64 = 16 << 20;
const SECTOR: u64 = 512;
/// Written to the header last, so its absence means /var was never finished.
const MARK: &[u8] = b"crucible-var 1\n";
/// Where the agent keeps the recovery record, once /var is finished.
const RECORD: std::ops::Range<usize> = 4096..8192;
/// Where an installer leaves the machine config, on the EFI system partition,
/// and where it ends up.
const SEED: &str = "crucible/machine.json";
const CONFIG: &str = "lib/crucible/machine.json";
/// Where it says that /var is to be reset, if this has anything in it.
const RESET: &str = "crucible/reset";
/// Where it goes if /var has one already, for the agent to check first.
const NEWER: &str = "lib/crucible/machine.json.new";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [var, esp] = args.as_slice() else {
        eprintln!("usage: crucible-var <partition of /var> <EFI system partition>");
        return ExitCode::FAILURE;
    };
    match open(Path::new(var), Path::new(esp)) {
        Ok(device) => {
            // It's tried again at the next boot. Until then the node may as
            // well try with what it has.
            if let Err(e) = reset(&device, Path::new(esp)) {
                log(&format!("couldn't reset /var: {e}"));
            }
            println!("{}", device.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            log(&format!("refusing /var: {e}"));
            ExitCode::FAILURE
        }
    }
}

fn open(var: &Path, esp: &Path) -> Result<PathBuf> {
    let finished = is_finished(var)?;
    let mut tpm = Tpm::open()?;
    match (held(&mut tpm)?, finished) {
        (Held::Wrapped(wrapped), true) => {
            let seed = read_seed(esp)?;
            let copies = with_mounted(esp, "vfat", MsFlags::MS_RDONLY, copy::read)?;
            let configs = seed.iter().map(|s| s.0.clone()).chain(copies.iter().cloned());
            let (config, key) = online::unlock(&mut tpm, configs, &wrapped)?;
            let device = map(var, &key)?;
            log("opened /var with the TPM's key and a key server's");
            if copies.len() != 2 || copies.iter().any(|c| *c != config) {
                // Before the installer's is removed, which stays if this fails.
                let written = with_mounted(esp, "vfat", MsFlags::empty(), |esp| {
                    copy::write(esp, &config, |c| crucible_trust::verify(c, &mut tpm).is_ok())
                });
                if let Err(e) = written {
                    log(&format!("couldn't copy the machine config, trying again at the next boot: {e}"));
                    return Ok(device);
                }
            }
            if let Err(e) = take_newer(&device, esp) {
                log(&format!("couldn't take the machine config of a reinstall: {e}"));
            }
            Ok(device)
        }
        (Held::Wrapped(_), false) => Err("it's empty, but this machine's TPM has a key for another".into()),
        (Held::Plain(key), true) => {
            let device = map(var, &key)?;
            log("opened /var with the TPM's key");
            // A node with a /var starts without this too.
            if let Err(e) = take_newer(&device, esp) {
                log(&format!("couldn't take the machine config of a reinstall: {e}"));
            }
            Ok(device)
        }
        // The disk came from another machine, or this one has a new TPM.
        (Held::Nothing, true) => {
            require_secure_boot()?;
            let key = online::take_over(&mut tpm, read_seed(esp)?)?;
            let device = map(var, &key)?;
            with_mounted(&device, "ext4", MsFlags::empty(), |_| Ok(()))
                .map_err(|e| format!("the key that was transferred is for another disk: {e}"))?;
            // Only a key that opens it: from here on this machine takes no other.
            tpm.store(VAR_KEY, &key)?;
            log("took over another machine's /var, and stored its key in the TPM");
            if let Err(e) = take_newer(&device, esp) {
                log(&format!("couldn't take the machine config of a reinstall: {e}"));
            }
            Ok(device)
        }
        (Held::Nothing, false) => {
            // Without it PCR 7 vouches for nothing, and the key would open
            // for any OS.
            require_secure_boot()?;
            let mut key = Secret(vec![0; KEY]);
            File::open("/dev/urandom")?.read_exact(&mut key.0)?;
            let device = map(var, &key)?;
            make(&device, esp)?;
            // Only once /var is complete: a machine that has a key never
            // formats a disk again.
            tpm.store(VAR_KEY, &key)?;
            finish(var, esp)?;
            log("made /var, encrypted with a new key in the TPM");
            Ok(device)
        }
        // Either the power went after the key was stored, or someone put in
        // an empty disk. Only the first has a filesystem under the key.
        (Held::Plain(key), false) => {
            let device = map(var, &key)?;
            with_mounted(&device, "ext4", MsFlags::MS_RDONLY, |_| Ok(()))
                .map_err(|_| "it's empty, but this machine's TPM has a key for another")?;
            finish(var, esp)?;
            log("finished making /var");
            Ok(device)
        }
    }
}

/// Whether the partition holds a finished /var. Anything in its header but
/// the mark or zeros is someone else's data, and is left alone.
fn is_finished(var: &Path) -> Result<bool> {
    let mut header = Vec::new();
    File::open(var)?.take(HEADER).read_to_end(&mut header)?;
    if header.len() as u64 != HEADER {
        return Err("its partition is too small".into());
    }
    if header.starts_with(MARK) {
        // Nothing here opens the record, so whatever it holds is fine.
        header[RECORD].fill(0);
    }
    let (mark, rest) = header.split_at(MARK.len());
    if rest.iter().any(|b| *b != 0) || (mark != MARK && mark.iter().any(|b| *b != 0)) {
        return Err("its partition holds something a node didn't put there".into());
    }
    Ok(mark == MARK)
}

/// Maps the encrypted part of the partition.
fn map(var: &Path, key: &Secret) -> Result<PathBuf> {
    let mut f = File::open(var)?;
    let sectors = f.seek(SeekFrom::End(0))? / SECTOR;
    let offset = HEADER / SECTOR;
    let sectors = sectors.checked_sub(offset).filter(|s| *s > 0).ok_or("its partition is too small")?;
    let mut table = table(var, offset, key);
    let device = crucible_dm::create("crucible-var", sectors, "crypt", &table, Access::ReadWrite);
    // SAFETY: zeros are valid UTF-8, and the string isn't used again.
    wipe(unsafe { table.as_bytes_mut() });
    Ok(device?)
}

/// The same cipher and layout as LUKS2's defaults. `crucible recovery` tells
/// people how to open it with cryptsetup, so it has to change too.
fn table(var: &Path, offset: u64, key: &Secret) -> String {
    // Big enough from the start: growing would leave copies of the key.
    let mut table = String::with_capacity(512);
    table.push_str("aes-xts-plain64 ");
    for b in &key.0 {
        let _ = write!(table, "{b:02x}");
    }
    let _ = write!(table, " 0 {} {offset}", var.display());
    table
}

/// Formats the new /var and puts the machine config on it, if there is one.
fn make(device: &Path, esp: &Path) -> Result<()> {
    let out = Command::new("/usr/bin/mkfs.ext4").args(["-q", "-F", "-L", "crucible-var"]).arg(device).output()?;
    if !out.status.success() {
        return Err(format!("mkfs.ext4: {}", String::from_utf8_lossy(&out.stderr).trim()).into());
    }
    let Some(config) = read_seed(esp)? else { return Ok(()) };
    with_mounted(device, "ext4", MsFlags::empty(), |var| write_config(&var.join(CONFIG), &config))
}

/// Moves the machine config a reinstall left to /var, beside the one the node
/// has. The agent takes it only if the site signed it, so a planted one
/// changes nothing.
fn take_newer(device: &Path, esp: &Path) -> Result<()> {
    let Some(config) = read_seed(esp)? else { return Ok(()) };
    with_mounted(device, "ext4", MsFlags::empty(), |var| write_config(&var.join(NEWER), &config))?;
    wipe_seed(esp)?;
    log("moved a reinstall's machine config to /var");
    Ok(())
}

/// Resets /var if the installer says so. Who can write that on the disk could
/// as well erase it.
fn reset(device: &Path, esp: &Path) -> Result<()> {
    let wanted = with_mounted(esp, "vfat", MsFlags::MS_RDONLY, |esp| match fs::metadata(esp.join(RESET)) {
        Ok(file) => Ok(file.len() > 0),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{RESET}: {e}").into()),
    })?;
    if !wanted {
        return Ok(());
    }
    log("resetting /var, as the installer was ordered to");
    let control_plane = with_mounted(device, "ext4", MsFlags::empty(), reset::reset)?;
    with_mounted(esp, "vfat", MsFlags::empty(), |esp| Ok(fs::remove_file(esp.join(RESET))?))?;
    log(if control_plane {
        "reset /var, and kept what makes it a control-plane node"
    } else {
        "reset /var, so the node joins again"
    });
    Ok(())
}

fn read_seed(esp: &Path) -> Result<Option<Secret>> {
    with_mounted(esp, "vfat", MsFlags::MS_RDONLY, |esp| match fs::read(esp.join(SEED)) {
        Ok(config) => Ok(Some(Secret(config))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {SEED}: {e}").into()),
    })
}

/// Writes a machine config whole or not at all.
fn write_config(path: &Path, config: &Secret) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let directory = path.parent().ok_or("no directory")?;
    fs::create_dir_all(directory)?;
    let temporary = path.with_extension("part");
    let _ = fs::remove_file(&temporary);
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
    f.write_all(&config.0)?;
    f.sync_all()?;
    fs::rename(&temporary, path)?;
    Ok(File::open(directory)?.sync_all()?)
}

/// Removes what the installer left, then marks /var as finished. Until then
/// both are tried again at the next boot.
fn finish(var: &Path, esp: &Path) -> Result<()> {
    wipe_seed(esp)?;
    let mut f = OpenOptions::new().write(true).open(var)?;
    f.write_all(MARK)?;
    Ok(f.sync_all()?)
}

fn wipe_seed(esp: &Path) -> Result<()> {
    with_mounted(esp, "vfat", MsFlags::empty(), |esp| {
        let path = esp.join(SEED);
        match OpenOptions::new().write(true).open(&path) {
            Ok(mut f) => {
                // The partition isn't encrypted, so overwrite it too. An SSD
                // may still keep the old blocks for a while.
                let size = f.metadata()?.len();
                std::io::copy(&mut std::io::repeat(0).take(size), &mut f)?;
                f.sync_all()?;
                Ok(fs::remove_file(path)?)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{SEED}: {e}").into()),
        }
    })
}

/// Mounts a device for as long as the action takes.
fn with_mounted<T>(device: &Path, kind: &str, how: MsFlags, action: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    let at = Path::new("/run/crucible-var");
    fs::create_dir_all(at)?;
    let flags = how | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some(device), at, Some(kind), flags, None::<&str>).map_err(|e| format!("mount {}: {e}", device.display()))?;
    let result = action(at);
    umount(at)?;
    result
}

fn require_secure_boot() -> Result<()> {
    let read = |name: &str| -> Result<u8> {
        let path = format!("/sys/firmware/efi/efivars/{name}-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        // Four bytes of attributes, then the value.
        fs::read(&path).map_err(|e| format!("{name}: {e}"))?.get(4).copied().ok_or_else(|| "it's empty".into())
    };
    if read("SecureBoot")? == 1 && read("SetupMode")? == 0 {
        Ok(())
    } else {
        Err("Secure Boot is off, so a key in the TPM would protect nothing".into())
    }
}

fn log(msg: &str) {
    let line = format!("<5>crucible-var: {msg}\n");
    if fs::write(OsStr::new("/dev/kmsg"), line).is_err() {
        eprintln!("crucible-var: {msg}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn partition(name: &str, start: &[u8], size: u64) -> PathBuf {
        let path = std::env::temp_dir().join(format!("crucible-var-{}-{name}", std::process::id()));
        fs::write(&path, start).unwrap();
        OpenOptions::new().write(true).open(&path).unwrap().set_len(size).unwrap();
        path
    }

    #[test]
    fn a_partition_is_new_finished_or_left_alone() {
        let check = |name, start: &[u8], size| {
            let path = partition(name, start, size);
            let result = is_finished(&path).map_err(|e| e.to_string());
            fs::remove_file(path).unwrap();
            result
        };
        assert_eq!(check("new", b"", HEADER), Ok(false));
        assert_eq!(check("finished", MARK, HEADER), Ok(true));
        let with_record = |start: &[u8]| [start, &vec![0; RECORD.start - start.len()], &[1; 4096]].concat();
        assert_eq!(check("record", &with_record(MARK), HEADER), Ok(true));
        assert!(check("only a record", &with_record(b""), HEADER).is_err());
        assert!(check("more", &[with_record(MARK), vec![1]].concat(), HEADER).is_err());
        assert!(check("luks", b"LUKS\xba\xbe", HEADER).is_err());
        assert!(check("ext4", &[vec![0; 1080], vec![0x53, 0xef]].concat(), HEADER).is_err());
        assert!(check("small", b"", HEADER - 1).is_err());
    }

    #[test]
    fn the_table_has_the_key_and_the_offset() {
        let table = table(Path::new("/dev/vda4"), 32768, &Secret(vec![0xab; KEY]));
        assert_eq!(table, format!("aes-xts-plain64 {} 0 /dev/vda4 32768", "ab".repeat(KEY)));
        assert!(table.len() < 512);
    }
}
