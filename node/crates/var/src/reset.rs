//! Deletes what isn't on /var's keep list (docs/node-trust.md, "What's on
//! /var"), when a reinstall asked for it. It does so before anything on /var is
//! read, so a node whose state is broken gets new state.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::Result;

/// What every node keeps. Anything below one of these is kept too.
const KEEP: &[&str] = &[
    "lost+found",
    // Where a site may put data of its own, such as local volumes.
    "local",
    "lib/rook",
    "lib/etcd",
    "lib/crucible/machine.json",
    "lib/crucible/machine.json.new",
    "lib/crucible/machine-id",
    "lib/crucible/recovery",
    "lib/crucible/boot-key.json",
    "lib/crucible/api-servers.json",
    // The cluster's CA, until kubeadm has it.
    "lib/crucible/ca.key",
    "lib/crucible/ca.crt",
];

/// What a control-plane node keeps as well, as it can't join again: etcd still
/// has it for a member. A worker without these joins again.
const KEEP_CONTROL_PLANE: &[&str] = &[
    "lib/crucible/bootstrapped",
    "lib/crucible/kubernetes",
    "lib/kubelet/config.yaml",
    "lib/kubelet/instance-config.yaml",
    "lib/kubelet/kubeadm-flags.env",
    "lib/kubelet/pki",
];

/// Says that kubeadm is done. Without it the agent undoes what's left of the
/// last time and joins again, so a reset that's cut off leaves no half a node.
const FIRST: &str = "lib/crucible/bootstrapped";

/// Resets /var, and returns whether it's a control-plane node's.
pub fn reset(var: &Path) -> Result<bool> {
    // Either is enough. If in doubt, more is kept.
    let control_plane =
        ["lib/etcd", "lib/crucible/kubernetes/pki/ca.key"].iter().any(|p| fs::symlink_metadata(var.join(p)).is_ok());
    let mut keep: Vec<&Path> = KEEP.iter().map(Path::new).collect();
    if control_plane {
        keep.extend(KEEP_CONTROL_PLANE.iter().map(Path::new));
    } else {
        match fs::remove_file(var.join(FIRST)) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(format!("{FIRST}: {e}").into()),
            _ => fs::File::open(var)?.sync_all()?,
        }
    }
    clean(var, Path::new(""), &keep)?;
    Ok(control_plane)
}

fn clean(var: &Path, directory: &Path, keep: &[&Path]) -> Result<()> {
    for entry in fs::read_dir(var.join(directory))? {
        let entry = entry?;
        let path = directory.join(entry.file_name());
        if keep.contains(&path.as_path()) {
            continue;
        }
        // Neither follows symbolic links.
        let is_directory = entry.file_type()?.is_dir();
        if is_directory && keep.iter().any(|k| k.starts_with(&path)) {
            clean(var, &path, keep)?;
            continue;
        }
        let removed = if is_directory { fs::remove_dir_all(entry.path()) } else { fs::remove_file(entry.path()) };
        removed.map_err(|e| format!("delete {}: {e}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    struct Var(PathBuf);

    impl Var {
        fn new(name: &str, files: &[&str]) -> Self {
            let var = Self(std::env::temp_dir().join(format!("crucible-reset-{}-{name}", std::process::id())));
            let _ = fs::remove_dir_all(&var.0);
            for file in files {
                let path = var.0.join(file);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, file).unwrap();
            }
            var
        }

        fn files(&self) -> Vec<String> {
            fn walk(at: &Path, root: &Path, found: &mut Vec<String>) {
                for entry in fs::read_dir(at).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() && !path.is_symlink() {
                        walk(&path, root, found);
                    } else {
                        found.push(path.strip_prefix(root).unwrap().to_str().unwrap().into());
                    }
                }
            }
            let mut found = Vec::new();
            walk(&self.0, &self.0, &mut found);
            found.sort();
            found
        }
    }

    impl Drop for Var {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const KEPT: [&str; 4] =
        ["lib/crucible/machine-id", "lib/crucible/machine.json", "lib/rook/mon-a/data", "local/volume/data"];
    const NODE: [&str; 4] = [
        "lib/crucible/bootstrapped",
        "lib/crucible/kubernetes/kubelet.conf",
        "lib/kubelet/config.yaml",
        "lib/kubelet/pki/kubelet-client-current.pem",
    ];
    const GONE: [&str; 6] = [
        "lib/cni/bin/cilium",
        "lib/containers/storage/overlay/1/diff/file",
        "lib/crucible/unheard-of",
        "lib/kubelet/pods/1/volumes/file",
        "lib/kubelet/cpu_manager_state",
        "log/pods/1.log",
    ];

    fn sorted(lists: &[&[&str]]) -> Vec<String> {
        let mut all: Vec<_> = lists.concat().into_iter().map(String::from).collect();
        all.sort();
        all
    }

    #[test]
    fn a_worker_keeps_its_data_and_joins_again() {
        let var = Var::new("worker", &[&KEPT[..], &NODE, &GONE].concat());
        assert!(!reset(&var.0).unwrap());
        assert_eq!(var.files(), sorted(&[&KEPT]));
        // One that was cut off is made again.
        assert!(!reset(&var.0).unwrap());
        assert_eq!(var.files(), sorted(&[&KEPT]));
    }

    #[test]
    fn a_control_plane_node_stays_one() {
        for mark in ["lib/etcd/member/wal/0.wal", "lib/crucible/kubernetes/pki/ca.key"] {
            let var = Var::new("control-plane", &[&KEPT[..], &NODE, &GONE, &[mark]].concat());
            assert!(reset(&var.0).unwrap());
            assert_eq!(var.files(), sorted(&[&KEPT, &NODE, &[mark]]));
        }
    }

    #[test]
    fn links_are_deleted_and_not_followed() {
        let var = Var::new("links", &["local/data"]);
        std::os::unix::fs::symlink(var.0.join("local"), var.0.join("run")).unwrap();
        std::os::unix::fs::symlink(var.0.join("local"), var.0.join("lib")).unwrap();
        reset(&var.0).unwrap();
        assert_eq!(var.files(), ["local/data"]);
    }
}
