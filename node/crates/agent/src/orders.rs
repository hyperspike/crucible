//! Follows the operator's orders for this node (docs/node-trust.md, "How a node
//! gets its orders").
//!
//! They're annotations of its own Node, which is all that kubelet's certificate
//! lets a node read, and the operator also hands each one to the agent's API
//! (api, Order) as it writes it. The annotation is the record, and what a
//! node that wasn't reached finds; the call is what's quick, and what reaches
//! a node that can't read its Node. Both go through `Follower::follow`, which
//! follows an order once, whichever comes first.

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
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

/// An order of the operator's, from the Node or through the agent's API.
#[derive(Clone, Debug, PartialEq)]
pub enum Order {
    /// For the boot with this ID only.
    Reboot { boot: String, start: Start },
    /// The name of a retired control-plane node, whose etcd member to remove.
    RemoveMember(String),
    /// A snapshot to take.
    Backup(backup::Order),
    /// A release to move to.
    Upgrade(upgrade::Order),
    /// The images of a Kubernetes version to pull before that.
    Pull(images::Order),
    /// The certificates to renew.
    Renew(certs::Order),
}

/// What to start with a reboot.
#[derive(Clone, Debug, PartialEq)]
pub enum Start {
    Node,
    Installer,
}

/// Where an order came from.
#[derive(Clone, Debug, PartialEq)]
pub enum Via {
    /// The node's Node.
    Node,
    /// The agent's API, from this caller.
    Api(String),
}

impl Order {
    /// One that came through the agent's API: its kind, and the JSON
    /// proto/crucible/node/v1/agent.proto describes. Its deadline isn't
    /// checked: the operator calls as it writes the order, so it's fresh, and
    /// this node's clock may be wrong. The boot of a reboot is.
    pub fn parse(kind: &str, json: &str) -> std::result::Result<Self, String> {
        fn read<T: serde::de::DeserializeOwned>(kind: &str, json: &str) -> std::result::Result<T, String> {
            serde_json::from_str(json).map_err(|e| format!("that isn't an order to {kind}: {e}"))
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Reboot {
            boot: String,
            #[serde(default)]
            to: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Remove {
            name: String,
        }
        Ok(match kind {
            "reboot" => {
                let Reboot { boot, to } = read(kind, json)?;
                let start = match to.as_str() {
                    "" => Start::Node,
                    "installer" => Start::Installer,
                    _ => return Err(format!("a reboot is into the node or the installer, not {to:?}")),
                };
                if boot.is_empty() {
                    return Err("a reboot is for one boot, and this names none".into());
                }
                Order::Reboot { boot, start }
            }
            "remove-etcd-member" => {
                let Remove { name } = read(kind, json)?;
                if name.is_empty() {
                    return Err("it names no member".into());
                }
                Order::RemoveMember(name)
            }
            "backup" => Order::Backup(read(kind, json)?),
            "renew-certificates" => Order::Renew(read(kind, json)?),
            "upgrade" => Order::Upgrade(read(kind, json)?),
            "pull-images" => Order::Pull(read(kind, json)?),
            _ => return Err(format!("{kind:?} isn't an order")),
        })
    }

    fn control_plane_only(&self) -> bool {
        matches!(self, Order::RemoveMember(_) | Order::Backup(_) | Order::Pull(_) | Order::Renew(_))
    }
}

/// Follows orders, whichever way they come.
pub struct Follower {
    /// Of the Node, which answers go on.
    path: String,
    node: String,
    machine: String,
    boot: String,
    control_plane: bool,
    booted: Option<&'static upgrade::Booted>,
    backup: backup::Setup,
    upgrades: upgrade::Setup,
    /// Whether kubelet said the node was Ready when it last looked.
    ready: AtomicBool,
}

/// The one the agent's API hands orders to, once the orders' loop has
/// started.
static FOLLOWER: OnceLock<Follower> = OnceLock::new();
/// A reboot is under way: one is enough, by whichever way it was ordered.
static REBOOTING: AtomicBool = AtomicBool::new(false);
/// A removal of an etcd member is under way.
static REMOVING: Mutex<()> = Mutex::new(());

/// Follows an order that came through the agent's API from `by`. It's taken
/// when this returns, and done later.
pub fn deliver(order: Order, by: &str) -> std::result::Result<(), String> {
    let follower = FOLLOWER.get().ok_or("this node doesn't follow orders yet")?;
    follower.follow(order, Via::Api(by.into()))
}

impl Follower {
    /// Follows an order, unless it's under way or done: each kind of order
    /// remembers the ID of the last it took, and the answer on the Node says
    /// it's done. An order this node can't follow is refused.
    pub fn follow(&'static self, order: Order, via: Via) -> std::result::Result<(), String> {
        if order.control_plane_only() && !self.control_plane {
            return Err(format!("{} isn't a control-plane node", self.node));
        }
        let path = self.path.clone();
        match order {
            Order::Reboot { boot, start } => {
                if boot != self.boot {
                    return Err(format!("that reboot was for boot {boot}: this node has rebooted since"));
                }
                if REBOOTING.swap(true, Ordering::SeqCst) {
                    return Ok(());
                }
                let mut why = String::from("the operator ordered it");
                if start == Start::Installer {
                    why += ", into the installer";
                }
                if let Via::Api(by) = &via {
                    why += &format!(", through the agent's API, by {by}");
                }
                // After the answer has gone.
                let spawned = thread::Builder::new().name("reboot".into()).spawn(move || {
                    thread::sleep(Duration::from_secs(1));
                    if start == Start::Installer {
                        // The installer asks the site's server what to do,
                        // and changes nothing unless that says so. Without
                        // it, a reboot may still help.
                        if let Err(e) = installer_next() {
                            log(&format!("can't start the installer next: {e}"));
                        }
                    }
                    reboot(&why)
                });
                if let Err(e) = spawned {
                    REBOOTING.store(false, Ordering::SeqCst);
                    return Err(format!("can't reboot: {e}"));
                }
            }
            Order::RemoveMember(name) => {
                let node = self.node.clone();
                let run = move || {
                    // The other way it came, under way.
                    let Ok(_removing) = REMOVING.try_lock() else { return Ok(()) };
                    remove(&path, &name, &node).map_err(|e| format!("can't remove the etcd member of {name}: {e}"))
                };
                match via {
                    Via::Node => return run(),
                    // It may take etcd a while, longer than the operator waits.
                    Via::Api(_) => {
                        thread::Builder::new()
                            .name("remove-member".into())
                            .spawn(move || {
                                if let Err(e) = run() {
                                    log(&e);
                                }
                            })
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
            Order::Backup(order) => {
                backup::start(order, self.backup.clone(), self.node.clone(), self.machine.clone(), move |done| {
                    let answer = serde_json::to_string(&done).map(Some);
                    if let Err(e) =
                        answer.map_err(Into::into).and_then(|a| annotate(&path, BTreeMap::from([(BACKED_UP, a)])))
                    {
                        log(&format!("can't say how snapshot {} went: {e}", done.id));
                    }
                });
            }
            Order::Upgrade(order) => {
                let booted = self.booted.ok_or("this node can't tell which release it runs")?;
                let ready = self.ready.load(Ordering::SeqCst);
                upgrade::follow(order, booted, self.upgrades.clone(), ready, move |done| {
                    let answer = serde_json::to_string(&done).map(Some);
                    if let Err(e) =
                        answer.map_err(Into::into).and_then(|a| annotate(&path, BTreeMap::from([(UPGRADED, a)])))
                    {
                        log(&format!("can't say how upgrade {} went: {e}", done.id));
                    }
                });
            }
            Order::Pull(order) => {
                images::start(order, move |done| {
                    let answer = serde_json::to_string(&done).map(Some);
                    if let Err(e) =
                        answer.map_err(Into::into).and_then(|a| annotate(&path, BTreeMap::from([(PULLED_IMAGES, a)])))
                    {
                        log(&format!("can't say how pulling images went ({}): {e}", done.id));
                    }
                });
            }
            Order::Renew(order) => self.renew(order, true),
        }
        Ok(())
    }

    /// Renews the certificates. An order without `quorum` is the node's own,
    /// when nothing can order it.
    fn renew(&self, order: certs::Order, quorum: bool) {
        let path = self.path.clone();
        certs::start(order, quorum, move |done| {
            let answer = serde_json::to_string(&done).map(Some);
            if let Err(e) = answer.map_err(Into::into).and_then(|a| annotate(&path, BTreeMap::from([(RENEWED, a)]))) {
                log(&format!("can't say how renewing the certificates went ({}): {e}", done.id));
            }
        });
    }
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
    let follower = Follower {
        path: path.clone(),
        node: node.to_string(),
        machine,
        boot: boot.clone(),
        control_plane,
        booted,
        backup,
        upgrades,
        ready: AtomicBool::new(false),
    };
    if FOLLOWER.set(follower).is_err() {
        return Err("the orders' loop has started already".into());
    }
    let follower = FOLLOWER.get().ok_or("the orders' loop has no follower")?;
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
                report(booted.commit(follower.ready.load(Ordering::SeqCst)), "can't commit the slot this node runs");
            }
            let orders = match look(&path, &facts, &boot) {
                Ok(orders) => {
                    follower.ready.store(orders.ready, Ordering::SeqCst);
                    orders
                }
                Err(e) => {
                    report(Err(e), "can't look for orders");
                    Orders::default()
                }
            };
            let renewing = orders.list.iter().any(|o| matches!(o, Order::Renew(_)));
            for order in orders.list {
                // Those that aren't for this node are left alone, as they
                // always were: the operator sees no answer.
                if order.control_plane_only() && !control_plane
                    || matches!(order, Order::Upgrade(_)) && booted.is_none()
                {
                    continue;
                }
                if let Err(e) = follower.follow(order, Via::Node) {
                    report(Err(e.into()), "an order of the operator's");
                }
            }
            // With no order, and so little time left that no API server may
            // be left to give one.
            if control_plane
                && !renewing
                && let Some(order) = expiry.as_ref().and_then(|e| certs::own_order(e, std::time::SystemTime::now()))
            {
                follower.renew(order, false);
            }
            thread::sleep(LOOK_EVERY);
        }
    })?;
    Ok(())
}

/// What the operator ordered, on the Node.
#[derive(Default)]
struct Orders {
    /// In the order they're followed: a reboot last, since it ends the rest.
    list: Vec<Order>,
    /// Whether kubelet says the node is Ready.
    ready: bool,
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
    let list = [
        upgrading(&found, now).map(Order::Upgrade),
        pulling(&found, now).map(Order::Pull),
        removal(&found, now).map(Order::RemoveMember),
        snapshot(&found, now).map(Order::Backup),
        renewal(&found, now).map(Order::Renew),
        order(&found, boot, now).map(|start| Order::Reboot { boot: boot.to_string(), start }),
    ];
    Ok(Orders { list: list.into_iter().flatten().collect(), ready })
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
    fn reads_orders_from_the_api_as_from_the_node() {
        assert_eq!(
            Order::parse("reboot", r#"{"boot":"this"}"#),
            Ok(Order::Reboot { boot: "this".into(), start: Start::Node })
        );
        assert_eq!(
            Order::parse("reboot", r#"{"boot":"this","to":"installer"}"#),
            Ok(Order::Reboot { boot: "this".into(), start: Start::Installer })
        );
        assert_eq!(Order::parse("remove-etcd-member", r#"{"name":"cp3"}"#), Ok(Order::RemoveMember("cp3".into())));
        let renew = Order::parse("renew-certificates", r#"{"id":"r1","before":1001}"#).unwrap();
        assert!(matches!(renew, Order::Renew(o) if o.id == "r1"));
        let pull = Order::parse("pull-images", r#"{"id":"p1","before":1001,"kubernetes":"1.37.4"}"#).unwrap();
        assert!(matches!(pull, Order::Pull(o) if o.id == "p1"));
        // The annotation's own JSON, as the operator writes it.
        let backup = r#"{"id":"b1","cluster":"hub","before":1001,"targets":[]}"#;
        assert!(matches!(Order::parse("backup", backup), Ok(Order::Backup(o)) if o.id == "b1"));
        for (kind, json) in [
            ("reboot", r#"{"boot":""}"#),
            ("reboot", r#"{"boot":"this","to":"disk"}"#),
            ("reboot", r#"{"boot":"this","slot":"b"}"#),
            ("remove-etcd-member", r#"{"name":""}"#),
            ("upgrade", r#"{"id":"u1"}"#),
            ("wipe", "{}"),
        ] {
            assert!(Order::parse(kind, json).is_err(), "{kind} {json}");
        }
    }

    fn follower(control_plane: bool) -> &'static Follower {
        Box::leak(Box::new(Follower {
            path: "/api/v1/nodes/w1".into(),
            node: "w1".into(),
            machine: "m".into(),
            boot: "this".into(),
            control_plane,
            booted: None,
            backup: backup::Setup::default(),
            upgrades: upgrade::Setup::default(),
            ready: AtomicBool::new(false),
        }))
    }

    #[test]
    fn refuses_what_this_node_cant_follow() {
        let worker = follower(false);
        let via = Via::Api("CN=crucible-operator,O=crucible:node-operators, from 10.10.0.1".into());
        // A reboot ordered before the last one: following it would reboot
        // the node again.
        let last = worker.follow(Order::Reboot { boot: "last".into(), start: Start::Node }, via.clone());
        assert!(last.unwrap_err().contains("has rebooted since"));
        assert!(!REBOOTING.load(Ordering::SeqCst));
        for order in [
            Order::RemoveMember("cp3".into()),
            Order::Renew(certs::Order { id: "r1".into(), before: u64::MAX }),
            Order::Pull(images::Order { id: "p1".into(), before: u64::MAX, kubernetes: "1.37.4".into() }),
        ] {
            assert!(worker.follow(order, via.clone()).unwrap_err().contains("isn't a control-plane node"));
        }
        let hash = "ab".repeat(32);
        let upgrade: upgrade::Order = serde_json::from_str(&format!(
            r#"{{"id":"u1","before":1,"method":"Kexec","kubernetes":"1.37.4",
                "release":{{"blocks":1,"root":"{hash}","kernel":"{hash}"}}}}"#
        ))
        .unwrap();
        assert!(worker.follow(Order::Upgrade(upgrade), via).unwrap_err().contains("which release"));
    }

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
