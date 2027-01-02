use std::path::PathBuf;
use std::process::Stdio;

use forge_core::action::{ActionKind, ActionPreview, ActionTarget};
use forge_core::mirror::Refs;
use forge_core::packet::redact_secrets;
use forge_git::mirror::{
    OutgoingPlan, build_push_command, lock_outgoing_mirror, read_outgoing_remote_refs,
};

use crate::TransportError;

use super::{ActionTransport, Dispatch};

const EFFECT_DIGEST_MARKER: &str = "refs_sha256=";

pub fn refs_digest(refs: &Refs) -> String {
    let mut canonical = String::new();
    for (name, oid) in refs {
        canonical.push_str(name);
        canonical.push('\0');
        canonical.push_str(oid);
        canonical.push('\n');
    }
    forge_store::sha256_hex(canonical.as_bytes())
}

pub fn parse_effect_desired_digest(effect: &str) -> Option<&str> {
    let rest = effect.split(EFFECT_DIGEST_MARKER).nth(1)?;
    let digest = rest.split([')', ' ', '\n']).next()?;
    (digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())).then_some(digest)
}

/// Fenced `ActionTransport` for outgoing repository mirror pushes.
pub struct MirrorActionTransport {
    repo_id: String,
    local_path: PathBuf,
    account: String,
    expected_refs: Refs,
    plan: OutgoingPlan,
}

impl MirrorActionTransport {
    pub fn new(
        repo_id: impl Into<String>,
        local_path: impl Into<PathBuf>,
        account: impl Into<String>,
        expected_refs: Refs,
        plan: OutgoingPlan,
    ) -> Self {
        Self {
            repo_id: repo_id.into(),
            local_path: local_path.into(),
            account: account.into(),
            expected_refs,
            plan,
        }
    }

    pub fn plan(&self) -> &OutgoingPlan {
        &self.plan
    }

    pub fn into_plan(self) -> OutgoingPlan {
        self.plan
    }

    pub fn expected_revision(&self) -> String {
        if self.plan.conflicts().is_empty() {
            refs_digest(self.plan.actual_refs())
        } else {
            refs_digest(&self.expected_refs)
        }
    }

    pub fn desired_digest(&self) -> String {
        refs_digest(self.plan.desired_refs())
    }

    pub fn default_idempotency_key(
        &self,
        requesting_actor: &str,
        grant_id: Option<&str>,
    ) -> String {
        let material = format!(
            "push-mirror\0{}\0{}\0{}\0{}\0{}\0{}",
            self.repo_id,
            self.expected_revision(),
            self.desired_digest(),
            self.account,
            requesting_actor,
            grant_id.unwrap_or("")
        );
        format!(
            "push-mirror:{}",
            forge_store::sha256_hex(material.as_bytes())
        )
    }

    pub fn action_id_for_key(idempotency_key: &str) -> String {
        format!(
            "push-mirror-{}",
            &forge_store::sha256_hex(idempotency_key.as_bytes())[..24]
        )
    }

    pub fn preview(&self, idempotency_key: &str) -> ActionPreview {
        let redacted_remote = redact_secrets(self.plan.remote());
        ActionPreview {
            account: self.account.clone(),
            target: ActionTarget {
                repository: self.repo_id.clone(),
                subject: format!("mirror:{redacted_remote}"),
            },
            expected_revision: self.expected_revision(),
            effect: format!(
                "push {} refs to {} ({EFFECT_DIGEST_MARKER}{})",
                self.plan.updated_refs(),
                redacted_remote,
                self.desired_digest()
            ),
            cost: "remote mirror ref update (no monetary cost)".to_owned(),
            action_class: ActionKind::PushMirror.class(),
            action_kind: ActionKind::PushMirror,
            idempotency_key: idempotency_key.to_owned(),
        }
    }

    fn validate_preview(&self, preview: &ActionPreview) -> Result<(), TransportError> {
        if preview.is_complete() && preview == &self.preview(&preview.idempotency_key) {
            Ok(())
        } else {
            Err(failed("preview does not match the planned mirror push"))
        }
    }

    fn validate_target_and_desired(&self, preview: &ActionPreview) -> Result<(), TransportError> {
        let expected_subject = format!("mirror:{}", redact_secrets(self.plan.remote()));
        if preview.is_complete()
            && preview.action_kind == ActionKind::PushMirror
            && preview.action_class == ActionKind::PushMirror.class()
            && preview.account == self.account
            && preview.target.repository == self.repo_id
            && preview.target.subject == expected_subject
            && parse_effect_desired_digest(&preview.effect) == Some(self.desired_digest().as_str())
        {
            Ok(())
        } else {
            Err(failed("preview does not match the planned mirror push"))
        }
    }
}

impl ActionTransport for MirrorActionTransport {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        let expected_subject = format!("mirror:{}", redact_secrets(self.plan.remote()));
        if repository != self.repo_id || target != expected_subject {
            return Err(failed("unexpected mirror push target"));
        }
        let actual = read_outgoing_remote_refs(&self.local_path, self.plan.remote())
            .map_err(|error| TransportError::Failed(error.reason))?;
        Ok(refs_digest(&actual))
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_target_and_desired(preview)?;
        let actual = read_outgoing_remote_refs(&self.local_path, self.plan.remote())
            .map_err(|error| TransportError::Failed(error.reason))?;
        let live_digest = refs_digest(&actual);
        if live_digest == self.desired_digest() {
            Ok(true)
        } else if live_digest == preview.expected_revision {
            Ok(false)
        } else {
            Err(failed(
                "remote mirror refs match neither pre-push nor desired state",
            ))
        }
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.validate_preview(preview)?;
        let _lock = lock_outgoing_mirror(&self.local_path)
            .map_err(|error| TransportError::Failed(error.reason))?;
        let batch = match (
            self.plan.unblock_refs().is_empty(),
            self.plan.remaining_refs().is_empty(),
        ) {
            (true, true) => {
                dispatch.start(|| Ok(()))?;
                return Ok("mirror already up to date (0 refs updated)".to_owned());
            }
            (false, true) => self.plan.unblock_refs(),
            (true, false) => self.plan.remaining_refs(),
            (false, false) => {
                return Err(failed(
                    "mirror push plan must be split into single-batch actions before sending",
                ));
            }
        };
        let mut command = build_push_command(
            &self.local_path,
            self.plan.remote(),
            self.plan.actual_refs(),
            self.plan.desired_refs(),
            batch,
        );
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = dispatch.start(|| {
            command.spawn().map_err(|error| {
                TransportError::Failed(redact_secrets(&format!(
                    "could not run mirror push: {error}"
                )))
            })
        })?;
        let (status, _) = dispatch.wait_for_child(child)?;
        if !status.success() {
            return Err(TransportError::Failed(format!(
                "destination push failed ({status})"
            )));
        }
        Ok(format!(
            "pushed {} refs to {}",
            self.plan.updated_refs(),
            redact_secrets(self.plan.remote())
        ))
    }
}

fn failed(reason: &str) -> TransportError {
    TransportError::Failed(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use forge_git::mirror::{init_bare_mirror, plan_outgoing, sync_outgoing};
    use forge_store::SqliteStore;

    use super::*;

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn parses_desired_digest_from_effect() {
        let refs = Refs::from([("refs/heads/main".to_owned(), "a".repeat(40))]);
        let digest = refs_digest(&refs);
        let effect = format!("push 1 refs to /tmp/dest.git (refs_sha256={digest})");
        assert_eq!(parse_effect_desired_digest(&effect), Some(digest.as_str()));
        assert_eq!(parse_effect_desired_digest("no digest here"), None);
        assert_eq!(parse_effect_desired_digest("refs_sha256=not-hex"), None);
    }

    #[test]
    fn send_rejects_unsplit_two_batch_plan_without_pushing() {
        let root = std::env::temp_dir().join(format!("sup-mirror-unsplit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let local = root.join("local.git");
        let dest = root.join("dest.git");
        let work = root.join("work");
        init_bare_mirror(&local).unwrap();
        init_bare_mirror(&dest).unwrap();
        run_git(&root, &["init", "-b", "main", "work"]);
        run_git(
            &work,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-m",
                "initial",
            ],
        );
        run_git(
            &work,
            &[
                "push",
                local.to_str().unwrap(),
                "main",
                "HEAD:refs/heads/topic",
            ],
        );
        let baseline = sync_outgoing(&local, dest.to_str().unwrap(), &Refs::new()).unwrap();
        let head = baseline.remote_refs["refs/heads/main"].clone();
        run_git(&local, &["update-ref", "-d", "refs/heads/topic"]);
        run_git(&local, &["update-ref", "refs/heads/topic/sub", &head]);

        let unsplit = plan_outgoing(&local, dest.to_str().unwrap(), &baseline.remote_refs).unwrap();
        assert!(!unsplit.unblock_refs().is_empty());
        assert!(!unsplit.remaining_refs().is_empty());

        let transport = MirrorActionTransport::new(
            "org/repo",
            &local,
            "local:mirror:operator",
            baseline.remote_refs.clone(),
            unsplit,
        );
        let preview = transport.preview("unsplit-key");
        let store = SqliteStore::open(root.join("store.db")).unwrap();
        let generation = store.automation_generation().unwrap();
        let err = transport
            .send(&preview, Dispatch::new(&store, generation))
            .unwrap_err();
        assert!(
            err.to_string().contains("split into single-batch actions"),
            "unexpected error: {err}"
        );

        // Destination must remain untouched.
        let dest_refs = read_outgoing_remote_refs(&local, dest.to_str().unwrap()).unwrap();
        assert_eq!(dest_refs, baseline.remote_refs);
        drop(store);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn read_effect_applied_confirms_already_landed_replay() {
        let root = std::env::temp_dir().join(format!("sup-mirror-replay-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let local = root.join("local.git");
        let dest = root.join("dest.git");
        let work = root.join("work");
        init_bare_mirror(&local).unwrap();
        init_bare_mirror(&dest).unwrap();
        run_git(&root, &["init", "-b", "main", "work"]);
        run_git(
            &work,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-m",
                "initial",
            ],
        );
        run_git(&work, &["push", local.to_str().unwrap(), "main"]);

        // Capture the pre-push preview before the push lands.
        let pre_plan = plan_outgoing(&local, dest.to_str().unwrap(), &Refs::new()).unwrap();
        let pre_transport = MirrorActionTransport::new(
            "org/repo",
            &local,
            "local:mirror:operator",
            Refs::new(),
            pre_plan,
        );
        let stored_preview = pre_transport.preview("replay-key");

        // Land the push on destination without updating expected refs.
        run_git(&work, &["push", dest.to_str().unwrap(), "main"]);

        // Live plan now sees 0 updated refs, but read_effect_applied must still confirm the stored preview.
        let post_plan = plan_outgoing(&local, dest.to_str().unwrap(), &Refs::new()).unwrap();
        assert!(post_plan.is_noop());
        let post_transport = MirrorActionTransport::new(
            "org/repo",
            &local,
            "local:mirror:operator",
            Refs::new(),
            post_plan,
        );
        assert!(post_transport.read_effect_applied(&stored_preview).unwrap());

        let _ = fs::remove_dir_all(root);
    }
}
