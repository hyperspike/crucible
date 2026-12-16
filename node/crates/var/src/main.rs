//! crucible-var: makes and opens a node's encrypted /var.
//!
//!     crucible-var <partition of /var> <EFI system partition>
//!
//! crucible-init runs it before anything on /var is read, and mounts the
//! device whose path it prints. If it fails, the node doesn't start.
//!
//! The disk's key is kept in the TPM (tpm.rs), not on the disk, and nothing
//! the disk says is believed: the cipher and the layout are fixed here. So a
//! /var that was swapped, edited or never encrypted decrypts to noise, and
//! mounting it fails. The start of the partition is left free for a LUKS2
//! header, which would give people another way to open it.

mod tpm;

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use crucible_dm::Access;
use nix::mount::{MsFlags, mount, umount};
use tpm::{KEY, Stored, Tpm};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Space before the encrypted data, the size of a LUKS2 header.
const HEADER: u64 = 16 << 20;
const SECTOR: u64 = 512;
/// Written to the header last, so its absence means /var was never finished.
const MARK: &[u8] = b"crucible-var 1\n";
/// Where an installer leaves the machine config, on the EFI system partition,
/// and where it ends up.
const SEED: &str = "crucible/machine.json";
const CONFIG: &str = "lib/crucible/machine.json";

/// Bytes that are wiped when they're no longer needed.
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wipe(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: b is a valid reference; volatile, so it isn't optimized
        // away as a write nobody reads.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [var, esp] = args.as_slice() else {
        eprintln!("usage: crucible-var <partition of /var> <EFI system partition>");
        return ExitCode::FAILURE;
    };
    match open(Path::new(var), Path::new(esp)) {
        Ok(device) => {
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
    let stored = tpm.load()?;
    match (stored, finished) {
        (Stored::Key(key), true) => {
            let device = map(var, &key)?;
            log("opened /var with the TPM's key");
            Ok(device)
        }
        (Stored::Nothing, true) => Err("it's encrypted, and this machine's TPM has no key for it".into()),
        (Stored::Nothing, false) => {
            // Without it PCR 7 vouches for nothing, and the key would open
            // for any OS.
            require_secure_boot()?;
            let mut key = Secret([0; KEY]);
            File::open("/dev/urandom")?.read_exact(&mut key.0)?;
            let device = map(var, &key)?;
            make(&device, esp)?;
            // Only once /var is complete: a machine that has a key never
            // formats a disk again.
            tpm.store(&key)?;
            finish(var, esp)?;
            log("made /var, encrypted with a new key in the TPM");
            Ok(device)
        }
        // Either the power went after the key was stored, or someone put in
        // an empty disk. Only the first has a filesystem under the key.
        (Stored::Key(key), false) => {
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
    let (mark, rest) = header.split_at(MARK.len());
    if rest.iter().any(|b| *b != 0) || (mark != MARK && mark.iter().any(|b| *b != 0)) {
        return Err("its partition holds something a node didn't put there".into());
    }
    Ok(mark == MARK)
}

/// Maps the encrypted part of the partition.
fn map(var: &Path, key: &Secret<KEY>) -> Result<PathBuf> {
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

/// The same cipher and layout as LUKS2's defaults, so a LUKS2 header over the
/// same key describes the same data.
fn table(var: &Path, offset: u64, key: &Secret<KEY>) -> String {
    // Big enough from the start: growing would leave copies of the key.
    let mut table = String::with_capacity(512);
    table.push_str("aes-xts-plain64 ");
    for b in key.0 {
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
    let config = with_mounted(esp, "vfat", MsFlags::MS_RDONLY, |esp| match fs::read(esp.join(SEED)) {
        Ok(config) => Ok(Some(config)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {SEED}: {e}").into()),
    })?;
    with_mounted(device, "ext4", MsFlags::empty(), |var| {
        let Some(mut config) = config else { return Ok(()) };
        use std::os::unix::fs::OpenOptionsExt;
        let path = var.join(CONFIG);
        fs::create_dir_all(path.parent().ok_or("no directory")?)?;
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        f.write_all(&config)?;
        f.sync_all()?;
        wipe(&mut config);
        Ok(())
    })
}

/// Removes what the installer left, then marks /var as finished. Until then
/// both are tried again at the next boot.
fn finish(var: &Path, esp: &Path) -> Result<()> {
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
    })?;
    let mut f = OpenOptions::new().write(true).open(var)?;
    f.write_all(MARK)?;
    Ok(f.sync_all()?)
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
        assert!(check("luks", b"LUKS\xba\xbe", HEADER).is_err());
        assert!(check("ext4", &[vec![0; 1080], vec![0x53, 0xef]].concat(), HEADER).is_err());
        assert!(check("small", b"", HEADER - 1).is_err());
    }

    #[test]
    fn the_table_has_the_key_and_the_offset() {
        let table = table(Path::new("/dev/vda4"), 32768, &Secret([0xab; KEY]));
        assert_eq!(table, format!("aes-xts-plain64 {} 0 /dev/vda4 32768", "ab".repeat(KEY)));
        assert!(table.len() < 512);
    }
}
