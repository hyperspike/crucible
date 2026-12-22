//! Makes the node part of a cluster, once.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::handover::{Keys, PKI};
use crate::{Result, host};
use crucible_config::{Action, Machine};

/// Written once kubeadm has succeeded. Until then a failed or interrupted
/// attempt is undone and made again.
const DONE: &str = "/var/lib/crucible/bootstrapped";
const CONFIG: &str = "/run/crucible/kubeadm.yaml";

pub fn is_done() -> bool {
    Path::new(DONE).exists()
}

/// Removes what makes crucible-init start kubelet. An attempt that didn't
/// finish can leave it behind, and the pods kubelet then runs must not be there
/// while the node can still attest.
pub fn hold_kubelet() -> Result<()> {
    match fs::remove_file("/var/lib/kubelet/config.yaml") {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Runs `kubeadm init` or `kubeadm join`, with the configuration as given, and
/// keys that kubeadm is to use instead of making its own.
pub fn bootstrap(machine: &Machine, config: &str, keys: &Keys) -> Result<()> {
    let kubeadm = &machine.kubeadm;
    if fs::read_dir("/etc/kubernetes")?.next().is_some() {
        // What an attempt that didn't finish left behind. Nothing of value
        // can be in it: a node that ever joined has DONE.
        crate::log("undoing an unfinished kubeadm run");
        run(&["reset", "--force", "--cri-socket=unix:///run/crio/crio.sock"])?;
    }
    for (name, content) in keys {
        let path = Path::new(PKI).join(name);
        fs::create_dir_all(path.parent().ok_or("no directory")?)?;
        host::write(&path, content, if name.ends_with(".key") { 0o600 } else { 0o644 })?;
    }
    // Only ever in memory, because it can hold a token: /run is a tmpfs.
    host::write(Path::new(CONFIG), config, 0o600)?;
    if kubeadm.action == Action::Restore {
        crate::restore::etcd(CONFIG)?;
    }
    let action = match kubeadm.action {
        Action::Init | Action::Restore => "init",
        Action::Join => "join",
    };
    crate::log(&format!("running kubeadm {action}"));
    // kubeadm's output carries the join command, and with it a token, when
    // it isn't told to leave it out.
    let hide: &[&str] = if kubeadm.action.is_first() { &["--skip-token-print"] } else { &[] };
    // Over the data that was just restored.
    let keep: &[&str] =
        if kubeadm.action == Action::Restore { &["--ignore-preflight-errors=DirAvailable--var-lib-etcd"] } else { &[] };
    run(&[&[action, "--config", CONFIG], hide, keep].concat())?;
    fs::remove_file(CONFIG)?;
    host::write(Path::new(DONE), "", 0o644)?;
    match kubeadm.action {
        Action::Init => crate::ca::forget()?, // kubeadm keeps it from here on
        Action::Restore => crate::restore::forget()?,
        Action::Join => {}
    }
    crate::log(&format!("kubeadm {action} is done"));
    Ok(())
}

/// Runs kubeadm with its output in the agent's own, which crucible-init
/// keeps, and its last lines in the error.
pub(crate) fn run(args: &[&str]) -> Result<()> {
    run_with(Path::new("/usr/bin/kubeadm"), args)
}

/// Runs a kubeadm of another root, as an upgrade does with the new slot's.
pub(crate) fn run_with(kubeadm: &Path, args: &[&str]) -> Result<()> {
    output_with(kubeadm, args).map(drop)
}

/// Runs kubeadm as `run` does, and returns what it printed.
pub(crate) fn output(args: &[&str]) -> Result<String> {
    output_with(Path::new("/usr/bin/kubeadm"), args)
}

fn output_with(kubeadm: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new(kubeadm).args(args).stdin(Stdio::null()).output()?;
    let text = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    print!("{text}");
    if output.status.success() {
        return Ok(text.into_owned());
    }
    // Its preflight checks list every kernel option that's fine as well.
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty() && !l.contains("enabled\x1b[0m")).collect();
    let tail = lines[lines.len().saturating_sub(12)..].join("\n");
    Err(format!("kubeadm {} ended with {}:\n{tail}", args[0], output.status).into())
}
