use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::*;
use crate::stop::stop_with_read_back;

#[test]
fn stop_fences_ten_in_flight_dispatches_even_with_the_service_writer_open() {
    let root = std::env::temp_dir().join(format!("sup-ten-dispatches-{}", std::process::id()));
    let path = root.join("store.db");
    let service_writer = SqliteStore::open(&path).unwrap();
    let prepared = Barrier::new(11);
    let stopped = Barrier::new(11);
    let sends = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..10 {
            scope.spawn(|| {
                let store = SqliteStore::open_readonly(&path).unwrap();
                let dispatch = Dispatch::new(&store, store.automation_generation().unwrap());
                assert!(!store.is_automation_stopped().unwrap());
                prepared.wait();
                stopped.wait();
                assert!(
                    dispatch
                        .start(|| {
                            sends.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        })
                        .is_err()
                );
            });
        }
        prepared.wait();
        let start = Instant::now();
        let report = stop_with_read_back(&path, 100, "test", |_| panic!("no sends to read back"));
        stopped.wait();
        assert!(report.unwrap().revocations.is_some());
        assert!(start.elapsed() < Duration::from_secs(5));
    });
    assert_eq!(sends.load(Ordering::SeqCst), 0);
    assert!(service_writer.is_automation_stopped().unwrap());
    drop(service_writer);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[allow(clippy::disallowed_methods)]
#[test]
fn stop_terminates_in_flight_mirror_push_records_unconfirmed_and_runs_read_back() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    use forge_core::mirror::{MirrorConfig, Refs};
    use forge_git::mirror::plan_outgoing;

    use crate::stop::{StopActionOutcome, stop_all_automation};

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

    let root = std::env::temp_dir().join(format!("sup-mirror-stop-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let db_path = root.join("store.db");
    let local_bare = root.join("local.git");
    let dest_bare = root.join("dest.git");
    let work = root.join("work");
    let sentinel = root.join("hook-started");

    run_git(&root, &["init", "--bare", "local.git"]);
    run_git(&root, &["init", "--bare", "dest.git"]);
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
    run_git(&work, &["push", local_bare.to_str().unwrap(), "main"]);

    // Install a pre-receive hook that signals start and blocks until killed.
    let hook = dest_bare.join("hooks/pre-receive");
    fs::write(
        &hook,
        format!(
            "#!/bin/sh\ntouch '{}'\nsleep 30\nexit 1\n",
            sentinel.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();

    let mut store = SqliteStore::open(&db_path).unwrap();
    store
        .create_mirror(
            "org/mirror",
            &MirrorConfig::Outgoing {
                destination: dest_bare.to_str().unwrap().to_owned(),
            },
            local_bare.to_str().unwrap(),
            60,
            10,
        )
        .unwrap();

    let grant = Grant {
        id: "grant-mirror-1".to_owned(),
        actor: "mirror-agent".to_owned(),
        repository: "org/mirror".to_owned(),
        max_class: ActionClass::A2,
        kinds: vec![ActionKind::PushMirror],
        expires_at_ms: 10_000,
        rate_limit_count: 5,
        rate_limit_window_ms: 60_000,
        issued_by: "operator".to_owned(),
        issued_by_role: ActorRole::Human,
    };

    let plan = plan_outgoing(&local_bare, dest_bare.to_str().unwrap(), &Refs::new()).unwrap();
    let transport = MirrorActionTransport::new(
        "org/mirror",
        &local_bare,
        "local:mirror:operator",
        Refs::new(),
        plan,
    );
    {
        let mut pipeline = ActionPipeline::new(&mut store, &transport);
        pipeline.create_grant(&grant, 100).unwrap();
    }

    let idempotency_key = transport.default_idempotency_key("mirror-agent", Some(&grant.id));
    let action_id = MirrorActionTransport::action_id_for_key(&idempotency_key);
    let request = ActionRequest {
        id: action_id.clone(),
        preview: transport.preview(&idempotency_key),
        actors: ActionActors {
            initiator: "operator".to_owned(),
            agent: Some("mirror-agent".to_owned()),
            executor: "sup-mirror-cli".to_owned(),
            account: "local:mirror:operator".to_owned(),
        },
        grant_id: Some(grant.id.clone()),
        approval: None,
    };

    let db_for_stop = db_path.clone();
    let sentinel_for_stop = sentinel.clone();
    let stop_handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sentinel_for_stop.exists() {
            assert!(Instant::now() < deadline, "pre-receive hook never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        stop_all_automation(&db_for_stop, 200, "emergency halt").unwrap()
    });

    let start = Instant::now();
    let record = ActionPipeline::new(&mut store, &transport)
        .execute(&request, |_| {
            Ok(ActionConditions {
                now_ms: 150,
                permission_allowed: true,
                policy_allowed: true,
            })
        })
        .unwrap();
    let elapsed = start.elapsed();
    let first_report = stop_handle.join().unwrap();

    // Child process must have been terminated well before the 30s hook sleep.
    assert!(
        elapsed < Duration::from_secs(10),
        "push was not cancelled promptly: {elapsed:?}"
    );
    assert_eq!(record.state, ActionState::Unconfirmed.as_str());
    assert_eq!(first_report.revocations.as_ref().unwrap().paused_mirrors, 1);
    assert_eq!(first_report.revocations.as_ref().unwrap().revoked_grants, 1);
    assert!(first_report.actions.iter().any(|a| a.id == action_id));

    let log = store.list_action_log(&action_id).unwrap();
    let states: Vec<&str> = log.iter().map(|entry| entry.entry.state.as_str()).collect();
    assert!(states.contains(&"sending"));
    assert!(states.contains(&"unconfirmed"));
    drop(store);

    // Even after the push process exited and writer is closed, observing pre-push refs
    // cannot rule out a remote git-receive-pack still applying the push, so stop read-back
    // settles the action as unknown rather than not_sent.
    let second_report = stop_all_automation(&db_path, 300, "emergency halt").unwrap();
    let settled = second_report
        .actions
        .iter()
        .find(|a| a.id == action_id)
        .expect("action present in stop report");
    assert_eq!(settled.outcome, StopActionOutcome::Unknown);

    // Verify confirmed read-back when remote actually matches desired refs.
    fs::remove_file(&hook).unwrap();
    let mut store = SqliteStore::open(&db_path).unwrap();
    store.resume_automation(ActorRole::Human).unwrap();
    run_git(&work, &["push", dest_bare.to_str().unwrap(), "main"]);
    let confirmed_id = "push-mirror-already-landed";
    let confirmed_preview = transport.preview("key-already-landed");
    let confirmed_request = ActionRequest {
        id: confirmed_id.to_owned(),
        preview: confirmed_preview.clone(),
        actors: request.actors.clone(),
        grant_id: Some(grant.id.clone()),
        approval: None,
    };
    let payload = serde_json::json!({
        "kind": ActionKind::PushMirror.as_str(),
        "class": ActionClass::A2.as_str(),
        "repository": confirmed_preview.target.repository,
        "subject": confirmed_preview.target.subject,
        "expected_revision": confirmed_preview.expected_revision,
        "effect": confirmed_preview.effect,
        "cost": confirmed_preview.cost,
    })
    .to_string();
    store
        .record_action_with_log(
            &NewAction {
                id: confirmed_request.id.clone(),
                idempotency_key: confirmed_preview.idempotency_key.clone(),
                action_class: ActionClass::A2.as_str().to_owned(),
                state: ActionState::Unconfirmed.as_str().to_owned(),
                actor: "mirror-agent".to_owned(),
                account: "local:mirror:operator".to_owned(),
                grant_id: Some(grant.id.clone()),
                payload,
                outcome: None,
                created_at_ms: 350,
                updated_at_ms: 350,
            },
            &NewActionLogEntry {
                action_id: confirmed_request.id.clone(),
                idempotency_key: confirmed_preview.idempotency_key.clone(),
                event_kind: "unconfirmed".to_owned(),
                state: ActionState::Unconfirmed.as_str().to_owned(),
                initiator: "operator".to_owned(),
                agent: Some("mirror-agent".to_owned()),
                executor: "sup-mirror-cli".to_owned(),
                account: "local:mirror:operator".to_owned(),
                grant_id: Some(grant.id.clone()),
                detail: "interrupted".to_owned(),
                created_at_ms: 350,
            },
        )
        .unwrap();
    drop(store);

    let confirmed_report = stop_all_automation(&db_path, 400, "recheck").unwrap();
    let confirmed_action = confirmed_report
        .actions
        .iter()
        .find(|a| a.id == confirmed_id)
        .expect("confirmed action present");
    assert_eq!(confirmed_action.outcome, StopActionOutcome::Confirmed);

    // Verify unknown read-back when destination is unreachable.
    fs::remove_dir_all(&dest_bare).unwrap();
    let mut store = SqliteStore::open(&db_path).unwrap();
    store.resume_automation(ActorRole::Human).unwrap();
    let unknown_id = "push-mirror-unreachable";
    let unknown_preview = transport.preview("key-unreachable");
    let unknown_payload = serde_json::json!({
        "kind": ActionKind::PushMirror.as_str(),
        "class": ActionClass::A2.as_str(),
        "repository": unknown_preview.target.repository,
        "subject": unknown_preview.target.subject,
        "expected_revision": unknown_preview.expected_revision,
        "effect": unknown_preview.effect,
        "cost": unknown_preview.cost,
    })
    .to_string();
    store
        .record_action_with_log(
            &NewAction {
                id: unknown_id.to_owned(),
                idempotency_key: unknown_preview.idempotency_key.clone(),
                action_class: ActionClass::A2.as_str().to_owned(),
                state: ActionState::Unconfirmed.as_str().to_owned(),
                actor: "mirror-agent".to_owned(),
                account: "local:mirror:operator".to_owned(),
                grant_id: Some(grant.id.clone()),
                payload: unknown_payload,
                outcome: None,
                created_at_ms: 450,
                updated_at_ms: 450,
            },
            &NewActionLogEntry {
                action_id: unknown_id.to_owned(),
                idempotency_key: unknown_preview.idempotency_key.clone(),
                event_kind: "unconfirmed".to_owned(),
                state: ActionState::Unconfirmed.as_str().to_owned(),
                initiator: "operator".to_owned(),
                agent: Some("mirror-agent".to_owned()),
                executor: "sup-mirror-cli".to_owned(),
                account: "local:mirror:operator".to_owned(),
                grant_id: Some(grant.id),
                detail: "interrupted".to_owned(),
                created_at_ms: 450,
            },
        )
        .unwrap();
    drop(store);

    let unknown_report = stop_all_automation(&db_path, 500, "offline").unwrap();
    let unknown_action = unknown_report
        .actions
        .iter()
        .find(|a| a.id == unknown_id)
        .expect("unknown action present");
    assert_eq!(unknown_action.outcome, StopActionOutcome::Unknown);

    let _ = fs::remove_dir_all(root);
}
