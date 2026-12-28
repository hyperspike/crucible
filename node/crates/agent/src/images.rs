//! Pulls the control-plane images of the Kubernetes version a control-plane
//! node is to take, on the operator's order, while the node still runs its
//! pods (docs/self-managed.md, "The rollout"). kubeadm would pull them itself
//! once the node is drained, and a slow registry would then keep it cordoned.
//!
//! It's the running root's kubeadm that pulls them, as the new root isn't
//! written yet. Within a minor that's the same images; across one, it may not
//! know the new etcd's, which the new kubeadm then pulls.

use std::fs;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::{Result, kubeadm, log, upgrade};

/// Where the images come from: the API server's, which kubeadm wrote.
const API_SERVER: &str = "/etc/kubernetes/manifests/kube-apiserver.yaml";

/// What internal/controller orders: v1alpha1.ImagePullOrder.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Order {
    pub id: String,
    pub before: u64,
    pub kubernetes: String,
}

/// The answer: v1alpha1.ImagePullReport. An error doesn't stop the rollout.
#[derive(Debug, Serialize, PartialEq)]
pub struct Answer {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The order being carried out, or the last one, so that it's done once a
/// boot.
static TAKEN: Mutex<Option<String>> = Mutex::new(None);

/// Pulls the images in a thread of its own, unless that order is under way or
/// done. `answer` is called at most once.
pub fn start(order: Order, answer: impl FnOnce(Answer) + Send + 'static) {
    let mut taken = TAKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if taken.as_deref() == Some(&order.id) {
        return;
    }
    *taken = Some(order.id.clone());
    drop(taken);
    let spawned = std::thread::Builder::new().name("images".into()).spawn(move || {
        let error = match pull(&order.kubernetes) {
            Ok(images) => {
                log(&format!("pulled the images of Kubernetes v{}: {}", order.kubernetes, images.join(" ")));
                None
            }
            Err(e) => {
                log(&format!("can't pull the images of Kubernetes v{}: {e}", order.kubernetes));
                Some(e.to_string())
            }
        };
        answer(Answer { id: order.id, error });
    });
    if let Err(e) = spawned {
        log(&format!("can't start pulling images: {e}"));
    }
}

/// Has kubeadm pull a version's images, from where the API server's came
/// from. Returns what it pulled.
fn pull(kubernetes: &str) -> Result<Vec<String>> {
    if !upgrade::is_version(kubernetes) {
        return Err(format!("{kubernetes:?} isn't a Kubernetes version").into());
    }
    let version = format!("--kubernetes-version=v{kubernetes}");
    let repository = fs::read_to_string(API_SERVER).ok().as_deref().and_then(repository);
    let repository = repository.map(|r| format!("--image-repository={r}"));
    let mut args = vec!["config", "images", "pull", &version, "--cri-socket=unix:///run/crio/crio.sock"];
    args.extend(repository.as_deref());
    let images = pulled(&kubeadm::output(&args)?);
    if images.is_empty() {
        return Err("kubeadm pulled nothing".into());
    }
    Ok(images)
}

/// The repository of the API server's image, as in a manifest of kubeadm's:
/// `image: registry.k8s.io/kube-apiserver:v1.37.4` has registry.k8s.io.
fn repository(manifest: &str) -> Option<String> {
    manifest.lines().find_map(|line| {
        let image = line.trim().strip_prefix("image:")?.trim().trim_matches(['"', '\'']);
        let (repository, _) = image.rsplit_once("/kube-apiserver:")?;
        (!repository.is_empty() && !repository.contains(char::is_whitespace)).then(|| repository.to_string())
    })
}

/// The images kubeadm says it pulled: `[config/images] Pulled <image>`.
fn pulled(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| line.split_once("] Pulled ").map(|(_, image)| image.trim().to_string()))
        .filter(|image| !image.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// The orders' loop and the agent's API both start an order here, so
    /// one that comes both ways is followed once.
    #[test]
    fn an_order_given_twice_is_followed_once() {
        let answers = Arc::new(AtomicUsize::new(0));
        let given = |id: &str| {
            let answers = answers.clone();
            // Not a version: it fails at once, without kubeadm.
            let order = Order { id: id.into(), before: u64::MAX, kubernetes: "next".into() };
            start(order, move |_| {
                answers.fetch_add(1, Ordering::SeqCst);
            });
        };
        given("p1");
        given("p1");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while answers.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        given("p1");
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(answers.load(Ordering::SeqCst), 1, "it was followed more than once");
        given("p2");
        while answers.load(Ordering::SeqCst) == 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(answers.load(Ordering::SeqCst), 2, "another order wasn't followed");
    }

    #[test]
    fn reads_an_order_and_writes_an_answer_as_the_operator_does() {
        let order: Order =
            serde_json::from_str(r#"{"id":"pull-1.37.4-20261222T120000Z","before":1000,"kubernetes":"1.37.4"}"#)
                .unwrap();
        assert_eq!((order.before, order.kubernetes.as_str()), (1000, "1.37.4"));
        let ok = Answer { id: "p1".into(), error: None };
        assert_eq!(serde_json::to_string(&ok).unwrap(), r#"{"id":"p1"}"#);
        let failed = Answer { id: "p1".into(), error: Some("no route".into()) };
        assert_eq!(serde_json::to_string(&failed).unwrap(), r#"{"id":"p1","error":"no route"}"#);
    }

    #[test]
    fn finds_the_repository_of_the_api_server() {
        let manifest = "spec:\n  containers:\n  - command:\n    - kube-apiserver\n    \
                        image: registry.k8s.io/kube-apiserver:v1.37.3\n    imagePullPolicy: IfNotPresent\n";
        assert_eq!(repository(manifest).as_deref(), Some("registry.k8s.io"));
        let mirror = "    image: \"mirror.example.com:5000/k8s/kube-apiserver:v1.37.3\"\n";
        assert_eq!(repository(mirror).as_deref(), Some("mirror.example.com:5000/k8s"));
        assert_eq!(repository("    image: kube-apiserver:v1.37.3\n"), None);
        assert_eq!(repository(""), None);
    }

    #[test]
    fn lists_what_kubeadm_pulled() {
        let output = "[config/images] Pulled registry.k8s.io/kube-apiserver:v1.37.4\n\
                      [config/images] Pulled registry.k8s.io/etcd:3.7.0-0\nW1222 a warning\n";
        assert_eq!(pulled(output), ["registry.k8s.io/kube-apiserver:v1.37.4", "registry.k8s.io/etcd:3.7.0-0"]);
        assert!(pulled("nothing\n").is_empty());
    }

    #[test]
    fn refuses_what_isnt_a_version() {
        assert!(pull("1.37.4 --config=/etc/shadow").is_err());
        assert!(pull("v1.37.4").is_err());
    }
}
