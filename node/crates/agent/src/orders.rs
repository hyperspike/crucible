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

use crate::{Result, api_proxy, backup, certs, etcd, images, log, reboot, upgrade};

/// internal/controller/repair.go writes and reads them.
const MACHINE: &str = "crucible.hyperspike.io/machine";
const BOOT: &str = "crucible.hyperspike.io/boot";
const MAY_WIPE: &str = "crucible.hyperspike.io/may-wipe";
const REBOOT: &str = "crucible.hyperspike.io/reboot";
const REBOOT_BEFORE: &str = "crucible.hyperspike.io/reboot-before";
const REBOOT_TO: &str = "crucible.hyperspike.io/reboot-to";
const REMOVE_MEMBER: &str = "crucible.hyperspike.io/remove-etcd-member";
const REMOVE_MEMBER_BEFORE: &str = "crucible.hyperspike.io/remove-etcd-member-before";
const REMOVED_MEMBER: &str = "crucible.hyperspike.io/removed-etcd-member";
/// internal/controller/backup.go writes the one and reads the other.
const BACKUP: &str = "crucible.hyperspike.io/backup";
const BACKED_UP: &str = "crucible.hyperspike.io/backed-up";
/// internal/controller/certificates.go reads the first and writes the order,
/// the second, and reads the answer.
const CERTIFICATES_EXPIRE: &str = "crucible.hyperspike.io/certificates-expire";
const RENEW: &str = "crucible.hyperspike.io/renew-certificates";
const RENEWED: &str = "crucible.hyperspike.io/renewed-certificates";
/// internal/controller/networkdevice.go reads it, for the node's DHCP lease.
const MAC: &str = "crucible.hyperspike.io/mac";
/// The upgrade controller reads the first and the last, and writes the other:
/// the release the node runs, the release to move to, and how that went.
const RELEASE: &str = "crucible.hyperspike.io/release";
const UPGRADE: &str = "crucible.hyperspike.io/upgrade";
const UPGRADED: &str = "crucible.hyperspike.io/upgraded";
/// The upgrade controller writes the order and reads the answer: a
/// control-plane node's images for the next Kubernetes version, pulled before
/// it's cordoned.
const PULL_IMAGES: &str = "crucible.hyperspike.io/pull-images";
const PULLED_IMAGES: &str = "crucible.hyperspike.io/pulled-images";

const LOOK_EVERY: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
struct Node {
    metadata: Metadata,
    #[serde(default)]
    status: Status,
}

#[derive(Default, Deserialize)]
struct Status {
    #[serde(default)]
    conditions: Vec<Condition>,
}

#[derive(Deserialize)]
struct Condition {
    #[serde(rename = "type")]
    kind: String,
    status: String,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

/// Looks for orders until the agent exits. `wipe` is what the machine config
/// says. The operator only needs it to know what's worth trying: the installer
/// looks in the config itself. Only a control-plane node removes etcd members
/// and takes snapshots, which it seals to `recovery_key`, its config's.
/// `mac` is the NIC with the node's address, which the operator can't tell
/// from the Machine's list of them. Upgrades fetch releases from the server in
/// `upgrades`.
pub fn start(
    node: &str,
    wipe: bool,
    control_plane: bool,
    mac: Option<String>,
    backup: backup::Setup,
    upgrades: upgrade::Setup,
) -> Result<()> {
    let path = format!("/api/v1/nodes/{node}");
    let node = node.to_string();
    let machine = crucible_trust::machine_id(&mut Tpm::open()?)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_string();
    let facts = [
        (MACHINE, Some(machine.clone())),
        (BOOT, Some(boot.clone())),
        (MAY_WIPE, wipe.then(|| "true".into())),
        (MAC, mac),
    ];
    // The disk and slot it booted from. A node that can't tell reports no
    // release, and the operator leaves it alone.
    let booted: Option<&'static upgrade::Booted> = match upgrade::Booted::find() {
        Ok(booted) => Some(Box::leak(Box::new(booted))),
        Err(e) => {
            log(&format!("can't tell which release this node runs: {e}"));
            None
        }
    };
    if control_plane && let Err(e) = certs::put_back(std::path::Path::new("/etc/kubernetes")) {
        log(&format!("can't put back what a renewal of the certificates took away: {e}"));
    }
    thread::Builder::new().name("orders".into()).spawn(move || {
        let mut problem = String::new();
        let mut report = |result: Result<()>, what: &str| match result {
            Ok(()) => problem.clear(),
            Err(e) if format!("{what}: {e}") != problem => {
                problem = format!("{what}: {e}");
                log(&problem);
            }
            Err(_) => {}
        };
        let mut ready = false;
        loop {
            // Read each time: kubelet rotates its own, and a renewal changes
            // the rest.
            let expiry = certs::earliest();
            if let Err(e) = &expiry {
                report(Err(format!("{e}").into()), "can't read when the certificates run out");
            }
            let expiry = expiry.ok().flatten();
            let mut facts = facts.to_vec();
            if let Some(e) = &expiry
                && let Ok(json) = serde_json::to_string(e)
            {
                facts.push((CERTIFICATES_EXPIRE, Some(json)));
            }
            if let Some(booted) = booted {
                let release = match booted.report().and_then(|r| Ok(serde_json::to_string(&r)?)) {
                    Ok(release) => Some(release),
                    Err(e) => {
                        report(Err(e), "can't say which release this node runs");
                        None
                    }
                };
                // Taken off rather than left stale.
                facts.push((RELEASE, release));
                report(booted.commit(ready), "can't commit the slot this node runs");
            }
            let orders = look(&path, &facts, &boot);
            if let Ok(o) = &orders {
                ready = o.ready;
            }
            if let (Ok(Orders { upgrade: Some(order), .. }), Some(booted)) = (&orders, booted) {
                let path = path.clone();
                upgrade::follow(order.clone(), booted, upgrades.clone(), ready, move |done| {
                    let answer = serde_json::to_string(&done).map(Some);
                    if let Err(e) =
                        answer.map_err(Into::into).and_then(|a| annotate(&path, BTreeMap::from([(UPGRADED, a)])))
                    {
                        log(&format!("can't say how upgrade {} went: {e}", done.id));
                    }
                });
            }
            if let Ok(Orders { pull: Some(order), .. }) = &orders
                && control_plane
            {
                let path = path.clone();
                images::start(order.clone(), move |done| {
                    let answer = serde_json::to_string(&done).map(Some);
                    if let Err(e) =
                        answer.map_err(Into::into).and_then(|a| annotate(&path, BTreeMap::from([(PULLED_IMAGES, a)])))
                    {
                        log(&format!("can't say how pulling images went ({}): {e}", done.id));
                    }
                });
            }
            if let Ok(Orders { remove_member: Some(name), .. }) = &orders
                && control_plane
            {
                report(remove(&path, name, &node), &format!("can't remove the etcd member of {name}"));
            }
            if let Ok(Orders { backup: Some(order), .. }) = &orders
                && control_plane
            {
                let path = path.clone();
                backup::start(order.clone(), backup.clone(), node.clone(), machine.clone(), move |done| {
                    let answer = serde_json::to_string(&done).map(Some);
                    if let Err(e) =
                        answer.map_err(Into::into).and_then(|a| annotate(&path, BTreeMap::from([(BACKED_UP, a)])))
                    {
                        log(&format!("can't say how snapshot {} went: {e}", done.id));
                    }
                });
            }
            let ordered = orders.as_ref().ok().and_then(|o| o.renew.clone());
            if control_plane {
                let quorum = ordered.is_some();
                // With no order, and so little time left that no API server
                // may be left to give one.
                let order =
                    ordered.or_else(|| expiry.as_ref().and_then(|e| certs::own_order(e, std::time::SystemTime::now())));
                if let Some(order) = order {
                    let path = path.clone();
                    certs::start(order, quorum, move |done| {
                        let answer = serde_json::to_string(&done).map(Some);
                        if let Err(e) =
                            answer.map_err(Into::into).and_then(|a| annotate(&path, BTreeMap::from([(RENEWED, a)])))
                        {
                            log(&format!("can't say how renewing the certificates went ({}): {e}", done.id));
                        }
                    });
                }
            }
            match orders.map(|o| o.start) {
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
                Ok(None) => {}
                Err(e) => report(Err(e), "can't look for orders"),
            }
            thread::sleep(LOOK_EVERY);
        }
    })?;
    Ok(())
}

/// What the operator ordered.
struct Orders {
    start: Option<Start>,
    /// The name of a retired control-plane node, whose etcd member to remove.
    remove_member: Option<String>,
    /// A snapshot to take.
    backup: Option<backup::Order>,
    /// A release to move to.
    upgrade: Option<upgrade::Order>,
    /// The images of a Kubernetes version to pull before that.
    pull: Option<images::Order>,
    /// Whether kubelet says the node is Ready.
    ready: bool,
    /// The certificates to renew.
    renew: Option<certs::Order>,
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

/// Puts the facts on the Node, if they aren't there yet, and returns the orders.
/// A fact that's None is taken off.
fn look(path: &str, facts: &[(&str, Option<String>)], boot: &str) -> Result<Orders> {
    let client = api_proxy::client()?;
    let mut answer = client.get(api_proxy::url(path)).call()?;
    // The API server's clock, which the order was made by or near to. This
    // node's own may be wrong.
    let date = answer.headers().get("date").ok_or("the API server doesn't say what time it is")?;
    let now = httpdate::parse_http_date(date.to_str()?)?.duration_since(UNIX_EPOCH)?.as_secs();
    let node: Node = serde_json::from_slice(&answer.body_mut().with_config().limit(4 << 20).read_to_vec()?)?;
    let found = node.metadata.annotations;
    if facts.iter().any(|(name, value)| found.get(*name) != value.as_ref()) {
        annotate(path, facts.iter().cloned().collect())?;
    }
    let ready = node.status.conditions.iter().any(|c| c.kind == "Ready" && c.status == "True");
    adopt_revocations(&found);
    Ok(Orders {
        start: order(&found, boot, now),
        remove_member: removal(&found, now),
        backup: snapshot(&found, now),
        upgrade: upgrading(&found, now),
        pull: pulling(&found, now),
        ready,
        renew: renewal(&found, now),
    })
}

/// The machine CA's revocation list on the Node, which control-plane nodes put
/// there, if it's newer than this node's. A control-plane node merges lists
/// as it puts them there, so it takes this one as a worker would.
fn adopt_revocations(annotations: &BTreeMap<String, String>) {
    let Some(offered) = annotations.get(crate::revocation::ANNOTATION) else { return };
    let trusted = match crate::identity::Identity::load() {
        Ok(Some(identity)) => identity.ca,
        _ => return, // Until the node has the machine CA to check it with.
    };
    let control_plane = crate::ca::machine().is_ok_and(|ca| ca.is_some());
    if let Err(e) = crate::revocation::store(control_plane).offer(&trusted, offered) {
        log(&format!("ignoring the revocation list on this node's Node: {e}"));
    }
}

fn annotate(path: &str, annotations: BTreeMap<&str, Option<String>>) -> Result<()> {
    let patch = serde_json::json!({"metadata": {"annotations": annotations}});
    api_proxy::client()?
        .patch(api_proxy::url(path))
        .header("Content-Type", "application/merge-patch+json")
        .send(serde_json::to_vec(&patch)?)?;
    Ok(())
}

/// Removes the member, and says so on this node's Node, which is what the
/// operator waits for before it removes the other's.
fn remove(path: &str, name: &str, own: &str) -> Result<()> {
    if etcd::remove_member(name, own)? {
        log(&format!("removed the etcd member of {name}, which is retired"));
    }
    annotate(path, BTreeMap::from([(REMOVED_MEMBER, Some(name.to_string()))]))
}

/// The member to remove, if the order hasn't been carried out or run out. It
/// runs out so that a node that was cut off doesn't follow it later, when a
/// new node may have the name.
fn removal(annotations: &BTreeMap<String, String>, now: u64) -> Option<String> {
    let name = annotations.get(REMOVE_MEMBER).filter(|n| !n.is_empty())?;
    let before = annotations.get(REMOVE_MEMBER_BEFORE)?.parse::<u64>().ok()?;
    (annotations.get(REMOVED_MEMBER) != Some(name) && now < before).then(|| name.clone())
}

/// The snapshot to take, if the order hasn't been answered or run out.
fn snapshot(annotations: &BTreeMap<String, String>, now: u64) -> Option<backup::Order> {
    let order: backup::Order = serde_json::from_str(annotations.get(BACKUP)?).ok()?;
    #[derive(Deserialize)]
    struct Answered {
        id: String,
    }
    let answered = annotations.get(BACKED_UP).and_then(|a| serde_json::from_str::<Answered>(a).ok());
    (answered.is_none_or(|a| a.id != order.id) && now < order.before).then_some(order)
}

/// The release to move to, if the order hasn't been answered or run out.
fn upgrading(annotations: &BTreeMap<String, String>, now: u64) -> Option<upgrade::Order> {
    let order: upgrade::Order = serde_json::from_str(annotations.get(UPGRADE)?).ok()?;
    #[derive(Deserialize)]
    struct Answered {
        id: String,
    }
    let answered = annotations.get(UPGRADED).and_then(|a| serde_json::from_str::<Answered>(a).ok());
    (answered.is_none_or(|a| a.id != order.id) && now < order.before).then_some(order)
}

/// The images to pull, if the order hasn't been answered or run out.
fn pulling(annotations: &BTreeMap<String, String>, now: u64) -> Option<images::Order> {
    let order: images::Order = serde_json::from_str(annotations.get(PULL_IMAGES)?).ok()?;
    #[derive(Deserialize)]
    struct Answered {
        id: String,
    }
    let answered = annotations.get(PULLED_IMAGES).and_then(|a| serde_json::from_str::<Answered>(a).ok());
    (answered.is_none_or(|a| a.id != order.id) && now < order.before).then_some(order)
}

/// The renewal to carry out, if it hasn't been answered or run out.
fn renewal(annotations: &BTreeMap<String, String>, now: u64) -> Option<certs::Order> {
    let order: certs::Order = serde_json::from_str(annotations.get(RENEW)?).ok()?;
    #[derive(Deserialize)]
    struct Answered {
        id: String,
    }
    let answered = annotations.get(RENEWED).and_then(|a| serde_json::from_str::<Answered>(a).ok());
    (answered.is_none_or(|a| a.id != order.id) && now < order.before).then_some(order)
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

    #[test]
    fn a_snapshot_is_taken_once_and_not_late() {
        let given = |annotations: &[(&str, &str)]| {
            let annotations = annotations.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            snapshot(&annotations, 1000).map(|o| o.id)
        };
        let order = (BACKUP, r#"{"id":"b1","cluster":"hub","before":1001,"targets":[]}"#);
        assert_eq!(given(&[order]), Some("b1".into()));
        assert_eq!(given(&[order, (BACKED_UP, r#"{"id":"b1","size":1}"#)]), None, "it's done");
        assert_eq!(given(&[order, (BACKED_UP, r#"{"id":"b0","size":1}"#)]), Some("b1".into()));
        let late = (BACKUP, r#"{"id":"b1","cluster":"hub","before":1000,"targets":[]}"#);
        assert_eq!(given(&[late]), None, "it ran out");
        assert_eq!(given(&[(BACKUP, "{")]), None);
        assert_eq!(given(&[]), None);
    }

    #[test]
    fn an_upgrade_is_followed_until_it_is_answered_or_late() {
        let given = |annotations: &[(&str, &str)]| {
            let annotations = annotations.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            upgrading(&annotations, 1000).map(|o| o.id)
        };
        let hash = "ab".repeat(32);
        let order = format!(
            r#"{{"id":"u1","before":1001,"method":"Kexec","kubeadm":"","kubernetes":"1.37.4",
                "release":{{"blocks":1,"root":"{hash}","kernel":"{hash}"}}}}"#
        );
        let order = (UPGRADE, order.as_str());
        assert_eq!(given(&[order]), Some("u1".into()));
        assert_eq!(given(&[order, (UPGRADED, r#"{"id":"u1"}"#)]), None, "it's done");
        assert_eq!(given(&[order, (UPGRADED, r#"{"id":"u1","error":"no"}"#)]), None, "it failed");
        assert_eq!(given(&[order, (UPGRADED, r#"{"id":"u0"}"#)]), Some("u1".into()));
        let late = order.1.replace("1001", "1000");
        assert_eq!(given(&[(UPGRADE, &late)]), None, "it ran out");
        assert_eq!(given(&[(UPGRADE, "{")]), None);
    }

    #[test]
    fn images_are_pulled_until_it_is_answered_or_late() {
        let given = |annotations: &[(&str, &str)]| {
            let annotations = annotations.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            pulling(&annotations, 1000).map(|o| o.id)
        };
        let order = (PULL_IMAGES, r#"{"id":"p1","before":1001,"kubernetes":"1.37.4"}"#);
        assert_eq!(given(&[order]), Some("p1".into()));
        assert_eq!(given(&[order, (PULLED_IMAGES, r#"{"id":"p1"}"#)]), None, "it's done");
        assert_eq!(given(&[order, (PULLED_IMAGES, r#"{"id":"p1","error":"no"}"#)]), None, "it failed");
        assert_eq!(given(&[order, (PULLED_IMAGES, r#"{"id":"p0"}"#)]), Some("p1".into()));
        assert_eq!(given(&[(PULL_IMAGES, r#"{"id":"p1","before":1000,"kubernetes":"1.37.4"}"#)]), None, "it ran out");
        assert_eq!(given(&[(PULL_IMAGES, "{")]), None);
    }

    #[test]
    fn reads_whether_the_node_is_ready() {
        let node: Node = serde_json::from_str(
            r#"{"metadata":{},"status":{"conditions":[{"type":"MemoryPressure","status":"False"},
                {"type":"Ready","status":"True"}]}}"#,
        )
        .unwrap();
        assert!(node.status.conditions.iter().any(|c| c.kind == "Ready" && c.status == "True"));
        let bare: Node = serde_json::from_str(r#"{"metadata":{}}"#).unwrap();
        assert!(bare.status.conditions.is_empty());
    }

    #[test]
    fn certificates_are_renewed_once_and_not_late() {
        let given = |annotations: &[(&str, &str)]| {
            let annotations = annotations.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            renewal(&annotations, 1000).map(|o| o.id)
        };
        let order = (RENEW, r#"{"id":"r1","before":1001}"#);
        assert_eq!(given(&[order]), Some("r1".into()));
        assert_eq!(given(&[order, (RENEWED, r#"{"id":"r1","expires":"2028-01-01T00:00:00Z"}"#)]), None, "it's done");
        assert_eq!(given(&[order, (RENEWED, r#"{"id":"r0","error":"no"}"#)]), Some("r1".into()));
        assert_eq!(given(&[(RENEW, r#"{"id":"r1","before":1000}"#)]), None, "it ran out");
        assert_eq!(given(&[(RENEW, "{")]), None);
        assert_eq!(given(&[]), None);
    }

    #[test]
    fn a_member_is_removed_once_and_not_late() {
        let given = |annotations: &[(&str, &str)]| {
            let annotations = annotations.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            removal(&annotations, 1000)
        };
        let order = [(REMOVE_MEMBER, "cp3"), (REMOVE_MEMBER_BEFORE, "1001")];
        assert_eq!(given(&order), Some("cp3".into()));
        assert_eq!(given(&[order[0], order[1], (REMOVED_MEMBER, "cp3")]), None, "it's done");
        assert_eq!(given(&[order[0], order[1], (REMOVED_MEMBER, "cp2")]), Some("cp3".into()));
        assert_eq!(given(&[order[0], (REMOVE_MEMBER_BEFORE, "1000")]), None, "it ran out");
        assert_eq!(given(&order[..1]), None);
        assert_eq!(given(&[(REMOVE_MEMBER, ""), order[1]]), None);
        assert_eq!(given(&[]), None);
    }
}
