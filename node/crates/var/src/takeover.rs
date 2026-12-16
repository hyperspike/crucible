//! Gets the key of a /var that another machine made, from the site.
//!
//! It's the one case where a node needs the network before it has a /var. The
//! site made the key for this machine's TPM with its offline recovery key
//! (crates/recovery), and gives it out only once the machine has attested.

use std::thread::sleep;
use std::time::Duration;

use crucible_attest::Want;
use crucible_config::{Machine, Secrets};
use crucible_recovery::Transfer;
use crucible_tpm::{Attester, Secret, Tpm};

use crate::{Result, log};

/// `config` is what the installer left: the one on /var can't be read yet, and
/// is the old machine's.
pub fn fetch(tpm: &mut Tpm, config: Option<Secret>) -> Result<Secret> {
    let config =
        config.ok_or("it's encrypted, this machine's TPM has no key for it, and no installer left a machine config")?;
    let json = crucible_trust::accept(&config.0, tpm).map_err(|e| format!("refusing the machine config: {e}"))?;
    let machine = Machine::parse(&json).map_err(|e| format!("the machine config isn't valid: {e}"))?;
    let from = machine.secrets.ok_or(
        "it's encrypted, this machine's TPM has no key for it, and the machine config names no server to ask for it",
    )?;
    let id = crucible_trust::machine_id(tpm)?;
    crucible_net::configure(&machine.network).map_err(|e| format!("configure the network: {e}"))?;
    log(&format!("/var is another machine's: asking {} for its key, as machine {id}", from.url));
    let mut delay = Duration::from_secs(2);
    let mut last = String::new();
    loop {
        match ask(tpm, &from, &id) {
            Ok(key) => return Ok(key),
            // A person may still have to make it, so this goes on for as long
            // as that takes.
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

fn ask(tpm: &mut Tpm, from: &Secrets, id: &str) -> Result<Secret> {
    let blob = crucible_attest::fetch(&from.url, &from.key, &[Want::VarKey], None, log)?
        .var_key
        .ok_or("the server has none")?;
    let transfer = Transfer::parse(&blob, id)?;
    let recovered = Attester::new(tpm)?.activate(transfer.credential, transfer.secret)?;
    let key = Secret(transfer.open(&recovered.0)?);
    log(&format!("got the key of machine {}'s /var", transfer.from));
    Ok(key)
}
