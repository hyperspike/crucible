//! The two cases where a node needs the network before it has a /var.
//!
//! One is a /var that another machine made. The site made its key for this
//! machine's TPM with its offline recovery key (crates/recovery). The other is
//! a node that's set to need a key server (crates/boot-key). Either way the
//! machine has to attest first.

use std::thread::sleep;
use std::time::Duration;

use crucible_attest::Want;
use crucible_boot_key::{BootKey, Wrapped};
use crucible_config::{Machine, Secrets};
use crucible_recovery::Transfer;
use crucible_tpm::{Attester, Secret, Tpm};

use crate::{Result, log};

/// How long one key server may take before the next is asked.
const SERVER: Duration = Duration::from_secs(10);

/// Gets the key of another machine's /var. `config` is what the installer
/// left: the one on /var can't be read yet, and is the old machine's.
pub fn take_over(tpm: &mut Tpm, config: Option<Secret>) -> Result<Secret> {
    let config =
        config.ok_or("it's encrypted, this machine's TPM has no key for it, and no installer left a machine config")?;
    let machine = accept(tpm, &config.0)?;
    let from = machine.secrets.as_ref().ok_or(
        "it's encrypted, this machine's TPM has no key for it, and the machine config names no server to ask for it",
    )?;
    let id = crucible_trust::machine_id(tpm)?;
    go_online(&machine)?;
    log(&format!("/var is another machine's: asking {} for its key, as machine {id}", from.url));
    // A person may still have to make it, so this goes on for as long as that
    // takes.
    Ok(keep_asking(|| {
        let blob = crucible_attest::fetch(&from.url, &from.key, &[Want::VarKey], None, log)?
            .var_key
            .ok_or("the server has none")?;
        let transfer = Transfer::parse(&blob, &id)?;
        let recovered = Attester::new(tpm)?.activate(transfer.credential, transfer.secret)?;
        let key = Secret(transfer.open(&recovered.0)?);
        log(&format!("got the key of machine {}'s /var", transfer.from));
        Ok(key)
    }))
}

/// Opens the disk's key with a key server's. Returns the machine config that
/// led to it too.
///
/// The TPM isn't told of that config here. One whose servers don't have the key
/// would otherwise take the place of one whose servers do.
pub fn unlock(tpm: &mut Tpm, configs: impl Iterator<Item = Vec<u8>>, wrapped: &Wrapped) -> Result<(Vec<u8>, Secret)> {
    let mut why = String::from("there's no machine config on the EFI system partition");
    let mut usable: Vec<(Vec<u8>, Machine, Vec<Secrets>)> = Vec::new();
    for config in configs {
        if usable.iter().any(|(c, ..)| *c == config) {
            continue;
        }
        let checked = crucible_trust::verify(&config, tpm).and_then(|json| Machine::parse(&json));
        match checked.and_then(|mut m| Ok((m.boot_key.take().ok_or("it names no key server")?.servers, m))) {
            Ok((servers, machine)) => usable.push((config, machine, servers)),
            Err(e) => why = e.to_string(),
        }
    }
    if usable.is_empty() {
        return Err(format!("it needs a key server, and nothing says which: {why}").into());
    }
    crucible_trust::measure_site(tpm)?;
    let id = wrapped.boot_key_id();
    log(&format!("/var needs boot key {id} from a key server"));
    Ok(keep_asking(|| {
        let mut why = Vec::new();
        for (config, machine, servers) in &usable {
            if let Err(e) = go_online(machine) {
                why.push(e.to_string());
                continue;
            }
            for server in servers {
                match ask(server, &id).and_then(|key| wrapped.open(&key)) {
                    Ok(key) => return Ok((config.clone(), key)),
                    Err(e) => why.push(format!("{}: {e}", server.url)),
                }
            }
        }
        Err(why.join("; ").into())
    }))
}

fn ask(server: &Secrets, id: &str) -> Result<BootKey> {
    BootKey::new(crucible_attest::fetch_boot_key(&server.url, &server.key, id, SERVER, log)?)
}

fn accept(tpm: &mut Tpm, config: &[u8]) -> Result<Machine> {
    let json = crucible_trust::accept(config, tpm).map_err(|e| format!("refusing the machine config: {e}"))?;
    Machine::parse(&json).map_err(|e| format!("the machine config isn't valid: {e}").into())
}

fn go_online(machine: &Machine) -> Result<()> {
    crucible_net::configure(&machine.network).map_err(|e| format!("configure the network: {e}").into())
}

/// Asks until there's an answer, and logs why there's none whenever that
/// changes. Giving up would only reboot the node into asking again.
fn keep_asking<T>(mut ask: impl FnMut() -> Result<T>) -> T {
    let mut delay = Duration::from_secs(2);
    let mut last = String::new();
    loop {
        match ask() {
            Ok(key) => return key,
            Err(e) if e.to_string() != last => {
                last = e.to_string();
                log(&format!("no key for /var yet: {last}"));
            }
            Err(_) => {}
        }
        sleep(delay);
        delay = (delay * 2).min(Duration::from_secs(60));
    }
}
