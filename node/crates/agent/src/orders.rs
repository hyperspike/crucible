//! Follows the operator's orders for this node (docs/node-trust.md, "How a node
//! gets its orders").
//!
//! They're annotations of its own Node, which is all that kubelet's certificate
//! lets a node read. So nothing on the node listens, and a node that's cut off
//! gets none.

use std::collections::BTreeMap;
use std::fs;
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use crucible_tpm::Tpm;
use serde::Deserialize;

use crate::{Result, api_proxy, log, reboot};

/// internal/controller/repair.go writes and reads them.
const MACHINE: &str = "crucible.hyperspike.io/machine";
const BOOT: &str = "crucible.hyperspike.io/boot";
const MAY_WIPE: &str = "crucible.hyperspike.io/may-wipe";
const REBOOT: &str = "crucible.hyperspike.io/reboot";
const REBOOT_BEFORE: &str = "crucible.hyperspike.io/reboot-before";
const REBOOT_TO: &str = "crucible.hyperspike.io/reboot-to";

const LOOK_EVERY: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
struct Node {
    metadata: Metadata,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

/// Looks for orders until the agent exits. `wipe` is what the machine config
/// says. The operator only needs it to know what's worth trying: the installer
/// looks in the config itself.
pub fn start(node: &str, wipe: bool) -> Result<()> {
    let path = format!("/api/v1/nodes/{node}");
    let machine = crucible_trust::machine_id(&mut Tpm::open()?)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_string();
    let facts = [(MACHINE, Some(machine)), (BOOT, Some(boot.clone())), (MAY_WIPE, wipe.then(|| "true".into()))];
    thread::Builder::new().name("orders".into()).spawn(move || {
        let mut problem = String::new();
        loop {
            match look(&path, &facts, &boot) {
                Ok(Some(Start::Node)) => reboot("the operator ordered it"),
                Ok(Some(Start::Installer)) => {
                    // The installer asks the site's server what to do, and
                    // changes nothing unless that says so. Without it, a
                    // reboot may still help.
                    if let Err(e) = installer_next() {
                        log(&format!("can't start the installer next: {e}"));
                    }
                    reboot("the operator ordered it, into the installer");
                }
                Ok(None) => problem.clear(),
                Err(e) if e.to_string() != problem => {
                    problem = e.to_string();
                    log(&format!("can't look for orders: {problem}"));
                }
                Err(_) => {}
            }
            thread::sleep(LOOK_EVERY);
        }
    })?;
    Ok(())
}

/// What to start with a reboot.
#[derive(Debug, PartialEq)]
enum Start {
    Node,
    Installer,
}

fn installer_next() -> Result<()> {
    let installer = crucible_efi::entries()?.into_iter().find(|e| e.is_named(crucible_efi::INSTALLER));
    crucible_efi::boot_next(installer.ok_or("the firmware has no entry for it")?.number)
}

/// Puts the facts on the Node, if they aren't there yet, and returns the order to
/// reboot, if there's one. A fact that's None is taken off.
fn look(path: &str, facts: &[(&str, Option<String>)], boot: &str) -> Result<Option<Start>> {
    let client = api_proxy::client()?;
    let mut answer = client.get(api_proxy::url(path)).call()?;
    // The API server's clock, which the order was made by or near to. This
    // node's own may be wrong.
    let date = answer.headers().get("date").ok_or("the API server doesn't say what time it is")?;
    let now = httpdate::parse_http_date(date.to_str()?)?.duration_since(UNIX_EPOCH)?.as_secs();
    let node: Node = serde_json::from_slice(&answer.body_mut().with_config().limit(4 << 20).read_to_vec()?)?;
    let found = node.metadata.annotations;
    if facts.iter().any(|(name, value)| found.get(*name) != value.as_ref()) {
        let facts: BTreeMap<_, _> = facts.iter().cloned().collect();
        let patch = serde_json::json!({"metadata": {"annotations": facts}});
        client
            .patch(api_proxy::url(path))
            .header("Content-Type", "application/merge-patch+json")
            .send(serde_json::to_vec(&patch)?)?;
    }
    Ok(order(&found, boot, now))
}

/// An order is for one boot and runs out, so it's followed once, and not by a
/// node that was cut off and is back.
fn order(annotations: &BTreeMap<String, String>, boot: &str, now: u64) -> Option<Start> {
    let before = annotations.get(REBOOT_BEFORE).and_then(|b| b.parse::<u64>().ok());
    if annotations.get(REBOOT).is_none_or(|b| b != boot) || before.is_none_or(|before| now >= before) {
        return None;
    }
    let installer = annotations.get(REBOOT_TO).is_some_and(|to| to == "installer");
    Some(if installer { Start::Installer } else { Start::Node })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_order_is_good_once_and_not_for_long() {
        let given = |annotations: &[(&str, &str)]| {
            let annotations = annotations.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            order(&annotations, "this", 1000)
        };
        assert_eq!(given(&[(REBOOT, "this"), (REBOOT_BEFORE, "1001")]), Some(Start::Node));
        let installer = [(REBOOT, "this"), (REBOOT_BEFORE, "1001"), (REBOOT_TO, "installer")];
        assert_eq!(given(&installer), Some(Start::Installer));
        assert_eq!(given(&installer[1..]), None);
        assert_eq!(given(&[(REBOOT, "last"), (REBOOT_BEFORE, "1001")]), None, "it has rebooted since");
        assert_eq!(given(&[(REBOOT, "this"), (REBOOT_BEFORE, "1000")]), None, "it ran out");
        assert_eq!(given(&[(REBOOT, "this")]), None);
        assert_eq!(given(&[(REBOOT, "this"), (REBOOT_BEFORE, "soon")]), None);
        assert_eq!(given(&[]), None);
    }
}
