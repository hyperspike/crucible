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
const REBOOT: &str = "crucible.hyperspike.io/reboot";
const REBOOT_BEFORE: &str = "crucible.hyperspike.io/reboot-before";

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

/// Looks for orders until the agent exits.
pub fn start(node: &str) -> Result<()> {
    let path = format!("/api/v1/nodes/{node}");
    let machine = crucible_trust::machine_id(&mut Tpm::open()?)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_string();
    thread::Builder::new().name("orders".into()).spawn(move || {
        let mut problem = String::new();
        loop {
            match look(&path, &machine, &boot) {
                Ok(true) => reboot("the operator ordered it"),
                Ok(false) => problem.clear(),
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

/// Says which machine and boot this is, if the Node doesn't yet, and returns
/// whether to reboot.
fn look(path: &str, machine: &str, boot: &str) -> Result<bool> {
    let client = api_proxy::client()?;
    let mut answer = client.get(api_proxy::url(path)).call()?;
    // The API server's clock, which the order was made by or near to. This
    // node's own may be wrong.
    let date = answer.headers().get("date").ok_or("the API server doesn't say what time it is")?;
    let now = httpdate::parse_http_date(date.to_str()?)?.duration_since(UNIX_EPOCH)?.as_secs();
    let node: Node = serde_json::from_slice(&answer.body_mut().with_config().limit(4 << 20).read_to_vec()?)?;
    let found = node.metadata.annotations;
    if found.get(MACHINE).map(String::as_str) != Some(machine) || found.get(BOOT).map(String::as_str) != Some(boot) {
        let patch = serde_json::json!({"metadata": {"annotations": {MACHINE: machine, BOOT: boot}}});
        client
            .patch(api_proxy::url(path))
            .header("Content-Type", "application/merge-patch+json")
            .send(serde_json::to_vec(&patch)?)?;
    }
    Ok(has_to_reboot(&found, boot, now))
}

/// An order is for one boot and runs out, so it's followed once, and not by a
/// node that was cut off and is back.
fn has_to_reboot(annotations: &BTreeMap<String, String>, boot: &str, now: u64) -> bool {
    let before = annotations.get(REBOOT_BEFORE).and_then(|b| b.parse::<u64>().ok());
    annotations.get(REBOOT).is_some_and(|b| b == boot) && before.is_some_and(|before| now < before)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_order_is_good_once_and_not_for_long() {
        let reboots = |order: &[(&str, &str)]| {
            let annotations = order.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            has_to_reboot(&annotations, "this", 1000)
        };
        assert!(reboots(&[(REBOOT, "this"), (REBOOT_BEFORE, "1001")]));
        assert!(!reboots(&[(REBOOT, "last"), (REBOOT_BEFORE, "1001")]), "it has rebooted since");
        assert!(!reboots(&[(REBOOT, "this"), (REBOOT_BEFORE, "1000")]), "it ran out");
        assert!(!reboots(&[(REBOOT, "this")]));
        assert!(!reboots(&[(REBOOT, "this"), (REBOOT_BEFORE, "soon")]));
        assert!(!reboots(&[]));
    }
}
