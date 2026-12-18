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
struct Member {
    /// A uint64, which the gateway may write as a string. It's sent back as it
    /// came.
    #[serde(rename = "ID")]
    id: Value,
    #[serde(default)]
    name: String,
    #[serde(default, rename = "clientURLs")]
    client_urls: Vec<String>,
}

/// Removes the member that kubeadm named after a node, unless it still answers.
/// Returns whether it was there. Never this node's own.
pub fn remove_member(name: &str, own: &str) -> Result<bool> {
    if name == own {
        return Err("it's this node's own".into());
    }
    let etcd = client(Duration::from_secs(15))?;
    let mut answer = post(&etcd, &format!("{ETCD}/v3/cluster/member/list"), &json!({}))?;
    let members: Members = serde_json::from_slice(&answer.body_mut().with_config().limit(1 << 20).read_to_vec()?)?;
    let found: Vec<_> = members.members.iter().filter(|m| m.name == name).collect();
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
        assert!(remove_member("cp1", "cp1").is_err());
    }
}
