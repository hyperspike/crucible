//! Removes the etcd member of a control-plane node that's gone for good, so
//! that a replacement can join (docs/node-trust.md, "Replacing a control-plane
//! node").
//!
//! It's done here, and not by the operator, because only control-plane nodes
//! can reach etcd: nothing else holds a certificate for it. It goes through
//! etcd's own HTTP gateway, with the API server's client certificate, so it
//! needs no etcd client.

use std::fs;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig};

use crate::Result;

/// This node's own member, as kubeadm sets it up.
pub(crate) const ETCD: &str = "https://127.0.0.1:2379";
const CA: &str = "/etc/kubernetes/pki/etcd/ca.crt";
/// kubeadm makes it on every control-plane node. etcd has no roles of its own,
/// so any certificate from its CA may change its members.
const CERTIFICATE: &str = "/etc/kubernetes/pki/apiserver-etcd-client.crt";
const KEY: &str = "/etc/kubernetes/pki/apiserver-etcd-client.key";
/// For asking a member whether it still answers. One that's up answers at once.
const ALIVE: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
struct Members {
    #[serde(default)]
    members: Vec<Member>,
}

#[derive(Deserialize)]
pub(crate) struct Member {
    /// A uint64, which the gateway may write as a string. It's sent back as it
    /// came.
    #[serde(rename = "ID")]
    pub id: Value,
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "peerURLs")]
    pub peer_urls: Vec<String>,
    #[serde(default, rename = "clientURLs")]
    pub client_urls: Vec<String>,
    #[serde(default, rename = "isLearner")]
    pub learner: bool,
}

/// etcd's members, as this node's own member lists them.
pub(crate) fn list() -> Result<Vec<Member>> {
    members(&client(Duration::from_secs(15))?)
}

/// A uint64 as the gateway writes it, in decimal.
pub(crate) fn id_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn members(etcd: &ureq::Agent) -> Result<Vec<Member>> {
    let mut answer = post(etcd, &format!("{ETCD}/v3/cluster/member/list"), &json!({}))?;
    let members: Members = serde_json::from_slice(&answer.body_mut().with_config().limit(1 << 20).read_to_vec()?)?;
    Ok(members.members)
}

/// How many members vote, and how many of the others answer: what's left if
/// this node's member stops for a while. It asks its own member for the list,
/// so the own member is the one at the URL it's asked through.
pub fn answering() -> Result<(usize, usize)> {
    let etcd = client(Duration::from_secs(15))?;
    let mut answer = post(&etcd, &format!("{ETCD}/v3/maintenance/status"), &json!({}))?;
    #[derive(Deserialize)]
    struct Status {
        header: Header,
    }
    #[derive(Deserialize)]
    struct Header {
        member_id: Value,
    }
    let own: Status = serde_json::from_slice(&answer.body_mut().with_config().limit(1 << 20).read_to_vec()?)?;
    let voting: Vec<_> = members(&etcd)?.into_iter().filter(|m| !m.learner).collect();
    let alive = client(ALIVE)?;
    let others = voting
        .iter()
        .filter(|m| !same_id(&m.id, &own.header.member_id))
        .filter(|m| {
            m.client_urls.iter().any(|url| {
                post(&alive, &format!("{}/v3/maintenance/status", url.trim_end_matches('/')), &json!({})).is_ok()
            })
        })
        .count();
    Ok((voting.len(), others))
}

/// The gateway writes a uint64 as a string or a number.
fn same_id(a: &Value, b: &Value) -> bool {
    id_text(a) == id_text(b)
}

/// Whether this node's own member takes connections. One that doesn't is out
/// of etcd's majority already, as on a node whose kubelet doesn't start, so
/// taking the node down costs etcd nothing.
pub fn serving() -> bool {
    std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], 2379).into(), ALIVE).is_ok()
}

/// Whether a control-plane node may be taken down for an upgrade: every member
/// answers, none reports an error, and none is a learner, which doesn't count
/// towards a majority. The node going down is one of them, so with one that's
/// already unwell etcd would lose its majority.
pub fn healthy() -> Result<()> {
    let etcd = client(Duration::from_secs(15))?;
    let members = members(&etcd)?;
    if members.is_empty() {
        return Err("etcd lists no members".into());
    }
    let alive = client(ALIVE)?;
    for member in &members {
        let name = if member.name.is_empty() { "one that hasn't started" } else { &member.name };
        if member.learner {
            return Err(format!("etcd member {name} is a learner").into());
        }
        let url = member.client_urls.first().ok_or_else(|| format!("etcd member {name} has no client URL"))?;
        let mut status = post(&alive, &format!("{}/v3/maintenance/status", url.trim_end_matches('/')), &json!({}))
            .map_err(|e| format!("etcd member {name} doesn't answer: {e}"))?;
        let status: Value = serde_json::from_slice(&status.body_mut().with_config().limit(1 << 20).read_to_vec()?)?;
        if let Some(errors) = status.get("errors").and_then(Value::as_array).filter(|e| !e.is_empty()) {
            return Err(format!("etcd member {name} has errors: {errors:?}").into());
        }
    }
    Ok(())
}

/// Removes the member that kubeadm named after a node, unless it still answers.
/// Returns whether it was there. Never this node's own.
pub fn remove_member(name: &str, own: &str) -> Result<bool> {
    if name == own {
        return Err("it's this node's own".into());
    }
    let etcd = client(Duration::from_secs(15))?;
    let members = members(&etcd)?;
    let found: Vec<_> = members.iter().filter(|m| m.name == name).collect();
    let member = match found[..] {
        [] => return Ok(false),
        [member] => member,
        _ => return Err(format!("etcd has {} members named {name}", found.len()).into()),
    };
    // Whoever ordered it can't tell a member that's off from one that only it
    // can't reach. Removing one that's up would lose a working member, and
    // the node behind it would stop working.
    let alive = client(ALIVE)?;
    for url in &member.client_urls {
        if post(&alive, &format!("{}/v3/maintenance/status", url.trim_end_matches('/')), &json!({})).is_ok() {
            return Err(format!("it still answers at {url}").into());
        }
    }
    // etcd refuses it if the members that are up would no longer be a majority.
    post(&etcd, &format!("{ETCD}/v3/cluster/member/remove"), &json!({"ID": member.id}))?;
    Ok(true)
}

pub(crate) fn post(agent: &ureq::Agent, url: &str, body: &Value) -> Result<ureq::http::Response<ureq::Body>> {
    Ok(agent.post(url).header("Content-Type", "application/json").send(serde_json::to_vec(body)?)?)
}

pub(crate) fn client(timeout: Duration) -> Result<ureq::Agent> {
    let read = |path: &str| fs::read(path).map_err(|e| format!("{path}: {e}"));
    let certificate =
        ClientCert::new_with_certs(&[Certificate::from_pem(&read(CERTIFICATE)?)?], PrivateKey::from_pem(&read(KEY)?)?);
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::new_with_certs(&[Certificate::from_pem(&read(CA)?)?]))
        .client_cert(Some(certificate))
        .build();
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .proxy(None)
        .tls_config(tls)
        .build()
        .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_gateways_members() {
        let members: Members = serde_json::from_str(
            r#"{"header":{"cluster_id":"1"},"members":[
                {"ID":"10276657743932975437","name":"cp1","peerURLs":["https://10.10.0.11:2380"],
                 "clientURLs":["https://10.10.0.11:2379"]},
                {"ID":"3","peerURLs":["https://10.10.0.13:2380"],"isLearner":true}]}"#,
        )
        .unwrap();
        assert_eq!(members.members[0].name, "cp1");
        assert_eq!(json!({"ID": members.members[0].id}).to_string(), r#"{"ID":"10276657743932975437"}"#);
        assert_eq!(members.members[0].client_urls, ["https://10.10.0.11:2379"]);
        // One that was added and hasn't started has no name yet.
        assert_eq!(members.members[1].name, "");
        assert!(members.members[1].client_urls.is_empty());
        assert!(!members.members[0].learner && members.members[1].learner);
        assert!(same_id(&members.members[0].id, &json!(10276657743932975437u64)));
        assert!(!same_id(&members.members[0].id, &json!("3")));
        assert!(remove_member("cp1", "cp1").is_err());
    }
}
