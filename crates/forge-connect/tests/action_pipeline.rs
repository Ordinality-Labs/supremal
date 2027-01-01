use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::process::{self, Command};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::TransportError;
use forge_connect::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, AddLabelAction,
    Dispatch, GitHubSubject,
};
use forge_core::action::{
    ActionActors, ActionDenial, ActionKind, ActionPreview, ActionState, ActorRole, Grant,
    GrantError, HumanApproval,
};
use forge_core::budget::{Cost, Credit, DAY_MS, Limits};
use forge_core::claim::{Actor, Delegation, Scope as ClaimScope, Work};
use forge_store::{
    SqliteStore,
    budget::{BudgetStore, JobRequest},
};

#[test]
fn stop_reads_back_uncertain_sends_and_stays_stopped_after_restart() {
    use forge_connect::stop::{StopActionOutcome, stop_with_read_back};
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    install(&mut store, &host);
    let confirmed = request("already-confirmed", ActionKind::AddLabel);
    assert_eq!(
        execute(&mut store, &host, &confirmed),
        ActionState::Confirmed
    );
    for id in ["confirmed-by-read", "not-sent-by-read", "unknown"] {
        let action = request(id, ActionKind::AddLabel);
        host.fail_send.set(Some(true));
        host.fail_read_back.set(true);
        assert_eq!(
            execute(&mut store, &host, &action),
            ActionState::Unconfirmed
        );
    }
    let path = store.path().to_owned();
    drop(store);
    let report = stop_with_read_back(&path, NOW + 1, "test stop", |preview| {
        match preview.idempotency_key.as_str() {
            key if key.contains("confirmed-by-read") => Ok(true),
            key if key.contains("not-sent-by-read") => Ok(false),
            key if key.contains("unknown") => {
                Err(TransportError::Offline("network down".to_owned()))
            }
            key => panic!("unexpected read-back: {key}"),
        }
    })
    .unwrap();
    assert_eq!(report.revocations.unwrap().revoked_grants, 1);
    assert_eq!(
        report
            .actions
            .iter()
            .map(|action| (action.id.as_str(), action.outcome))
            .collect::<Vec<_>>(),
        [
            ("already-confirmed", StopActionOutcome::Confirmed),
            ("confirmed-by-read", StopActionOutcome::Confirmed),
            ("not-sent-by-read", StopActionOutcome::NotSent),
            ("unknown", StopActionOutcome::Unknown),
        ]
    );
    let mut store = db.open();
    assert_eq!(
        store
            .get_action("confirmed-by-read")
            .unwrap()
            .unwrap()
            .state,
        "confirmed"
    );
    assert_eq!(
        store.get_action("not-sent-by-read").unwrap().unwrap().state,
        "not_sent"
    );
    assert_eq!(
        store.get_action("unknown").unwrap().unwrap().state,
        "unconfirmed"
    );
    assert!(store.resume_automation(ActorRole::Agent).is_err());
    let blocked = request("blocked", ActionKind::AddLabel);
    let mut pipeline = ActionPipeline::new(&mut store, &host);
    assert!(pipeline.execute(&blocked, conditions).is_err());
    assert!(store.list_grants().unwrap().is_empty());
    store.resume_automation(ActorRole::Human).unwrap();
    assert!(!store.is_automation_stopped().unwrap());
    assert!(store.list_grants().unwrap().is_empty());
}

const NOW: i64 = 100;

static NEXT_DB: AtomicUsize = AtomicUsize::new(0);

struct Database(PathBuf);

impl Database {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "supremal-action-{}-{}",
            std::process::id(),
            NEXT_DB.fetch_add(1, Ordering::Relaxed)
        )))
    }

    fn open(&self) -> SqliteStore {
        static EMPTY_STORE: OnceLock<Vec<u8>> = OnceLock::new();
        let path = self.0.join("store.db");
        if !path.exists() {
            let empty_store = EMPTY_STORE.get_or_init(|| {
                let seed = Self::new();
                let path = seed.0.join("store.db");
                drop(SqliteStore::open(&path).unwrap());
                std::fs::read(path).unwrap()
            });
            std::fs::create_dir_all(&self.0).unwrap();
            std::fs::write(&path, empty_store).unwrap();
        }
        SqliteStore::open(path).unwrap()
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Host {
    sends: Cell<u32>,
    reads: Cell<u32>,
    labels: RefCell<Vec<String>>,
    revision_changed: Cell<bool>,
    fail_send: Cell<Option<bool>>,
    fail_read_back: Cell<bool>,
    deny_permission: Cell<bool>,
}

impl ActionTransport for Host {
    fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
        if self.deny_permission.get() {
            return Err(TransportError::Failed("revision access revoked".to_owned()));
        }
        Ok(if self.revision_changed.get() {
            "new-head"
        } else {
            "head"
        }
        .to_owned())
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.reads.set(self.reads.get() + 1);
        if self.fail_read_back.get() {
            return Err(TransportError::Offline("read-back unavailable".to_owned()));
        }
        Ok(self.labels.borrow().contains(&preview.effect))
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        dispatch.start(|| {
            self.sends.set(self.sends.get() + 1);
            let failure = self.fail_send.get();
            if failure != Some(false) {
                // Push every effect, including duplicates, so the mock cannot mask a resend.
                self.labels.borrow_mut().push(preview.effect.clone());
            }
            if failure.is_some() {
                return Err(TransportError::Offline("reply lost".to_owned()));
            }
            Ok("effect applied".to_owned())
        })
    }

    fn permission_allowed(&self, _: &ActionPreview) -> Result<bool, TransportError> {
        Ok(!self.deny_permission.get())
    }
}

fn request(id: &str, kind: ActionKind) -> ActionRequest {
    let mut preview = AddLabelAction {
        repository: "org/repo".to_owned(),
        subject: GitHubSubject::PullRequest(27),
        label: "ready".to_owned(),
    }
    .preview("github-login", "head", id);
    preview.action_kind = kind;
    preview.action_class = kind.class();
    ActionRequest {
        id: id.to_owned(),
        preview,
        actors: ActionActors {
            initiator: "person".to_owned(),
            agent: Some("agent".to_owned()),
            executor: "local-process".to_owned(),
            account: "github-login".to_owned(),
        },
        grant_id: Some("grant".to_owned()),
        claim_id: Some(1),
        approval: None,
    }
}

fn install_claim(store: &SqliteStore, limits: Limits) -> i64 {
    let mut claims = SqliteStore::open_claims(store.path()).unwrap();
    let human = Actor {
        name: "person",
        role: ActorRole::Human,
    };
    let bot = Actor {
        name: "agent",
        role: ActorRole::Agent,
    };
    let work = Work {
        scope: ClaimScope::Incident,
        repository: "org/repo".into(),
        target: "27".into(),
    };
    let delegation = Delegation {
        id: "del-agent".into(),
        agent: "agent".into(),
        work: work.clone(),
        expires_at_ms: NOW + 20,
        max_attempts: 2,
        limits,
    };
    if claims.delegation(&delegation.id).unwrap().is_none() {
        claims
            .issue_delegation(human, &delegation, || NOW - 10)
            .unwrap();
    }
    claims
        .claim(bot, &work, &delegation.id, 20, || NOW)
        .unwrap()
        .id
}

fn grant(kinds: Vec<ActionKind>) -> Grant {
    Grant {
        id: "grant".to_owned(),
        actor: "agent".to_owned(),
        repository: "org/repo".to_owned(),
        max_class: kinds.iter().map(|kind| kind.class()).max().unwrap(),
        kinds,
        expires_at_ms: NOW + 20,
        rate_limit_count: 10,
        rate_limit_window_ms: 60,
        issued_by: "person".to_owned(),
        issued_by_role: ActorRole::Human,
    }
}

fn conditions(_: &ActionPreview) -> Result<ActionConditions, TransportError> {
    Ok(ActionConditions {
        now_ms: NOW,
        permission_allowed: true,
        policy_allowed: true,
    })
}

fn install(store: &mut SqliteStore, host: &Host) {
    ActionPipeline::new(store, host)
        .create_grant(&grant(vec![ActionKind::AddLabel]), NOW)
        .unwrap();
    install_claim(store, Limits::default());
}

fn execute(store: &mut SqliteStore, host: &Host, request: &ActionRequest) -> ActionState {
    let record = ActionPipeline::new(store, host)
        .execute(request, conditions)
        .unwrap();
    ActionState::parse(&record.state).unwrap()
}

#[test]
fn refuses_without_a_grant_and_logs_the_distinct_identities() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    let mut request = request("no-grant", ActionKind::AddLabel);
    request.grant_id = None;
    assert_eq!(execute(&mut store, &host, &request), ActionState::Refused);
    assert_eq!(host.sends.get(), 0);
    assert!(host.labels.borrow().is_empty());
    let log = store.list_action_log(&request.id).unwrap();
    assert_eq!(
        log.iter()
            .map(|event| event.entry.state.as_str())
            .collect::<Vec<_>>(),
        ["drafted", "previewed", "refused"]
    );
    assert!(log.windows(2).all(|pair| pair[0].seq < pair[1].seq));
    for event in &log {
        assert_eq!(event.entry.initiator, "person");
        assert_eq!(event.entry.agent.as_deref(), Some("agent"));
        assert_eq!(event.entry.executor, "local-process");
        assert_eq!(event.entry.account, "github-login");
        assert_eq!(event.entry.grant_id, None);
    }
}

#[test]
fn add_label_is_audited_and_a_confirmed_intent_is_not_sent_twice() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    install(&mut store, &host);
    let mut request = request("label", ActionKind::AddLabel);
    assert_eq!(execute(&mut store, &host, &request), ActionState::Confirmed);
    assert_eq!(execute(&mut store, &host, &request), ActionState::Confirmed);
    assert_eq!(&*host.labels.borrow(), &["ready"]);
    assert_eq!(host.sends.get(), 1);
    assert_eq!(host.reads.get(), 0);
    let log = store.list_action_log("label").unwrap();
    assert_eq!(
        log.iter()
            .map(|event| event.entry.state.as_str())
            .collect::<Vec<_>>(),
        ["drafted", "previewed", "approved", "sending", "confirmed"]
    );
    assert!(
        log.iter()
            .all(|event| event.entry.grant_id.as_deref() == Some("grant"))
    );
    request.preview.effect = "different".to_owned();
    assert!(matches!(
        ActionPipeline::new(&mut store, &host).execute(&request, conditions),
        Err(ActionError::Invalid(_))
    ));
    assert_eq!(host.sends.get(), 1);
}

#[test]
fn process_exit_at_each_send_boundary_recovers_without_duplicate_effects() {
    for (point, persisted) in [
        ("drafted", "drafted"),
        ("previewed", "previewed"),
        ("approved", "approved"),
        ("unapplied", "sending"),
        ("applied", "sending"),
    ] {
        let db = Database::new();
        let host = Host::default();
        let request = request("interrupted", ActionKind::AddLabel);
        install(&mut db.open(), &host);
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "interrupted_action_worker"])
            .env("SUP_ACTION_TEST_DB", &db.0)
            .env("SUP_ACTION_TEST_POINT", point)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(73),
            "{point}: {} {}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if db.0.join("host-label").exists() {
            host.labels
                .borrow_mut()
                .push(std::fs::read_to_string(db.0.join("host-label")).unwrap());
        }

        let mut store = db.open();
        assert_eq!(
            store.get_action(&request.id).unwrap().unwrap().state,
            persisted
        );
        assert_eq!(execute(&mut store, &host, &request), ActionState::Confirmed);
        assert_eq!(host.reads.get(), u32::from(persisted == "sending"));
        assert_eq!(host.sends.get(), u32::from(point != "applied"));
        assert_eq!(&*host.labels.borrow(), &["ready"]);
    }
}

#[test]
fn stop_reads_back_a_send_interrupted_before_its_reply() {
    use forge_connect::stop::{StopActionOutcome, stop_with_read_back};

    for (point, applied, expected) in [
        ("applied", true, StopActionOutcome::Confirmed),
        ("unapplied", false, StopActionOutcome::NotSent),
    ] {
        let db = Database::new();
        install(&mut db.open(), &Host::default());
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "interrupted_action_worker"])
            .env("SUP_ACTION_TEST_DB", &db.0)
            .env("SUP_ACTION_TEST_POINT", point)
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(73));
        let path = db.0.join("store.db");
        let store = SqliteStore::open_readonly(&path).unwrap();
        assert_eq!(
            store.get_action("interrupted").unwrap().unwrap().state,
            "sending"
        );
        drop(store);
        let report = stop_with_read_back(&path, NOW + 1, "test stop", move |preview| {
            assert_eq!(preview.idempotency_key, "interrupted");
            Ok(applied)
        })
        .unwrap();
        assert_eq!(report.actions.len(), 1);
        assert_eq!(report.actions[0].outcome, expected);
        assert_eq!(
            db.open().get_action("interrupted").unwrap().unwrap().state,
            expected.as_str()
        );
    }
}

#[test]
fn interrupted_action_worker() {
    let Some(dir) = std::env::var_os("SUP_ACTION_TEST_DB").map(PathBuf::from) else {
        return;
    };
    let point = std::env::var("SUP_ACTION_TEST_POINT").unwrap();
    struct ExitingHost<'a> {
        dir: &'a std::path::Path,
        point: &'a str,
    }
    impl ActionTransport for ExitingHost<'_> {
        fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
            if self.point == "approved" {
                process::exit(73);
            }
            Ok("head".to_owned())
        }

        fn read_effect_applied(&self, _: &ActionPreview) -> Result<bool, TransportError> {
            panic!("worker must exit before read-back");
        }

        fn send(
            &self,
            preview: &ActionPreview,
            dispatch: Dispatch<'_>,
        ) -> Result<String, TransportError> {
            dispatch.start(|| {
                if self.point == "applied" {
                    std::fs::write(self.dir.join("host-label"), &preview.effect).unwrap();
                }
                process::exit(73)
            })
        }
    }
    let mut store = SqliteStore::open(dir.join("store.db")).unwrap();
    let host = ExitingHost {
        dir: &dir,
        point: &point,
    };
    let request = request("interrupted", ActionKind::AddLabel);
    let mut calls = 0;
    ActionPipeline::new(&mut store, &host)
        .execute(&request, |preview| {
            calls += 1;
            if (point == "drafted" && calls == 2) || (point == "previewed" && calls == 3) {
                process::exit(73);
            }
            conditions(preview)
        })
        .unwrap();
    panic!("worker did not exit at the configured boundary");
}

#[test]
fn lost_reply_is_read_back_and_an_unclear_read_does_not_trigger_retry() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    install(&mut store, &host);
    let request = request("lost-reply", ActionKind::AddLabel);
    host.fail_send.set(Some(true));
    host.fail_read_back.set(true);
    assert_eq!(
        execute(&mut store, &host, &request),
        ActionState::Unconfirmed
    );
    assert_eq!(host.sends.get(), 1);
    host.fail_read_back.set(false);
    assert_eq!(execute(&mut store, &host, &request), ActionState::Confirmed);
    assert_eq!(host.sends.get(), 1);
    assert_eq!(host.reads.get(), 2);
}

#[test]
fn read_back_absence_allows_only_one_retry_across_invocations() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    install(&mut store, &host);
    let request = request("unapplied", ActionKind::AddLabel);
    host.fail_send.set(Some(false));
    assert_eq!(execute(&mut store, &host, &request), ActionState::NotSent);
    assert_eq!(execute(&mut store, &host, &request), ActionState::NotSent);
    assert_eq!(host.sends.get(), 2);
    assert_eq!(host.reads.get(), 2);
    assert!(host.labels.borrow().is_empty());
}

#[test]
fn rechecks_revision_permission_policy_and_expiration_before_writing() {
    for change in ["revision", "permission", "policy", "expiration"] {
        let db = Database::new();
        let mut store = db.open();
        let host = Host::default();
        install(&mut store, &host);
        let request = request("stale", ActionKind::AddLabel);
        let mut reads = 0;
        let result = ActionPipeline::new(&mut store, &host)
            .execute(&request, |preview| {
                reads += 1;
                let mut live = conditions(preview)?;
                if reads == 3 {
                    host.revision_changed.set(change == "revision");
                    host.deny_permission.set(change == "permission");
                } else if reads == 4 {
                    live.now_ms += if change == "expiration" { 20 } else { 0 };
                    live.policy_allowed = change != "policy";
                }
                Ok(live)
            })
            .unwrap();
        assert_eq!(result.state, "superseded", "{change}");
        assert_eq!(host.sends.get(), 0, "{change}");
        assert_eq!(
            store.list_action_log("stale").unwrap()[2].entry.state,
            "approved"
        );
    }
}

#[test]
fn retries_also_recheck_the_revision() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    install(&mut store, &host);
    let request = request("stale-retry", ActionKind::AddLabel);
    host.fail_send.set(Some(false));
    let result = ActionPipeline::new(&mut store, &host)
        .execute(&request, |preview| {
            host.revision_changed.set(host.sends.get() == 1);
            conditions(preview)
        })
        .unwrap();
    assert_eq!(result.state, "superseded");
    assert_eq!(host.sends.get(), 1);
    assert_eq!(host.reads.get(), 1);
}

#[test]
fn grants_obey_scope_and_the_rate_limit() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    let mut grant = grant(vec![ActionKind::AddLabel]);
    grant.rate_limit_count = 1;
    ActionPipeline::new(&mut store, &host)
        .create_grant(&grant, NOW)
        .unwrap();
    install_claim(&store, Limits::default());
    let mut out_of_scope = request("out-of-scope", ActionKind::AddLabel);
    out_of_scope.preview.target.repository = "org/another-repo".to_owned();
    assert_eq!(
        execute(&mut store, &host, &out_of_scope),
        ActionState::Refused
    );
    let wrong_kind = request("wrong-kind", ActionKind::Comment);
    assert_eq!(
        execute(&mut store, &host, &wrong_kind),
        ActionState::Refused
    );
    let mut wrong_actor = request("wrong-actor", ActionKind::AddLabel);
    wrong_actor.actors.agent = Some("other-agent".to_owned());
    assert_eq!(
        execute(&mut store, &host, &wrong_actor),
        ActionState::Refused
    );
    let first = request("first", ActionKind::AddLabel);
    let second = request("second", ActionKind::AddLabel);
    assert_eq!(execute(&mut store, &host, &first), ActionState::Confirmed);
    assert_eq!(execute(&mut store, &host, &second), ActionState::Refused);
    assert_eq!(host.sends.get(), 1);
}

#[test]
fn only_a_person_can_create_widen_or_renew_a_grant() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    let valid = grant(vec![ActionKind::AddLabel]);
    let mut pipeline = ActionPipeline::new(&mut store, &host);
    for role in [ActorRole::Agent, ActorRole::RepositoryText] {
        let mut unauthorized = valid.clone();
        unauthorized.issued_by_role = role;
        assert!(matches!(
            pipeline.create_grant(&unauthorized, NOW),
            Err(ActionError::Grant(GrantError::HumanRequired))
        ));
    }
    pipeline.create_grant(&valid, NOW).unwrap();
    let replacement = grant(vec![ActionKind::AddLabel, ActionKind::PushBranch]);
    for role in [ActorRole::Agent, ActorRole::RepositoryText] {
        assert!(matches!(
            pipeline.widen_grant(role, &replacement),
            Err(ActionError::Grant(GrantError::HumanRequired))
        ));
        assert!(matches!(
            pipeline.renew_grant(role, "grant", NOW + 40),
            Err(ActionError::Grant(GrantError::HumanRequired))
        ));
    }
    let before = store.get_grant("grant").unwrap().unwrap();
    assert_eq!(before.max_class, "A1");
    assert_eq!(before.expires_at_ms, NOW + 20);
    let mut pipeline = ActionPipeline::new(&mut store, &host);
    pipeline
        .widen_grant(ActorRole::Human, &replacement)
        .unwrap();
    pipeline
        .renew_grant(ActorRole::Human, "grant", NOW + 40)
        .unwrap();
    let records = store.list_grants().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].max_class, "A2");
    assert_eq!(records[0].expires_at_ms, NOW + 40);
}

#[test]
fn every_a3_action_requires_approval_of_its_exact_preview_by_a_person() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    let kinds = [
        ActionKind::Merge,
        ActionKind::Publish,
        ActionKind::Spend,
        ActionKind::ChangePolicy,
        ActionKind::Delete,
        ActionKind::SwitchAuthority,
    ];
    ActionPipeline::new(&mut store, &host)
        .create_grant(&grant(kinds.to_vec()), NOW)
        .unwrap();
    install_claim(&store, Limits::default());
    for kind in kinds {
        let req = request(kind.as_str(), kind);
        assert_eq!(execute(&mut store, &host, &req), ActionState::Refused);
        for role in [
            ActorRole::Agent,
            ActorRole::RepositoryText,
            ActorRole::Human,
        ] {
            let mut req = request(&format!("{kind:?}-{role:?}"), kind);
            let mut approved = req.preview.clone();
            if role == ActorRole::Human {
                approved.expected_revision = "different".to_owned();
            }
            req.approval = Some(HumanApproval {
                approver: "person".to_owned(),
                approver_role: role,
                approved_at_ms: NOW,
                preview: approved,
            });
            assert_eq!(execute(&mut store, &host, &req), ActionState::Refused);
        }
    }
    assert_eq!(host.sends.get(), 0);
    let mut req = request("approved-merge", ActionKind::Merge);
    req.approval = Some(HumanApproval {
        approver: "person".to_owned(),
        approver_role: ActorRole::Human,
        approved_at_ms: NOW,
        preview: req.preview.clone(),
    });
    assert_eq!(execute(&mut store, &host, &req), ActionState::Confirmed);
    assert_eq!(host.sends.get(), 1);
}

#[test]
fn incomplete_a2_preview_is_refused_even_with_a_grant() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    ActionPipeline::new(&mut store, &host)
        .create_grant(&grant(vec![ActionKind::PushBranch]), NOW)
        .unwrap();
    install_claim(&store, Limits::default());
    let mut req = request("missing-revision", ActionKind::PushBranch);
    req.preview.expected_revision.clear();
    assert_eq!(execute(&mut store, &host, &req), ActionState::Refused);
    assert_eq!(host.sends.get(), 0);
}

#[test]
fn branch_push_requires_a_grant_and_supersedes_when_the_head_moves() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    let req = request("ungranted-push", ActionKind::PushBranch);
    assert_eq!(execute(&mut store, &host, &req), ActionState::Refused);
    assert_eq!(host.sends.get(), 0);

    ActionPipeline::new(&mut store, &host)
        .create_grant(&grant(vec![ActionKind::PushBranch]), NOW)
        .unwrap();
    install_claim(&store, Limits::default());
    host.revision_changed.set(true);
    let req = request("moved-push", ActionKind::PushBranch);
    assert_eq!(execute(&mut store, &host, &req), ActionState::Superseded);
    assert_eq!(host.sends.get(), 0);

    host.revision_changed.set(false);
    let req = request("rehearsed-push", ActionKind::PushBranch);
    assert_eq!(execute(&mut store, &host, &req), ActionState::Confirmed);
    assert_eq!(host.sends.get(), 1);
}

#[test]
fn agent_actions_refuse_pre_approval_without_active_claim_or_valid_delegation() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    ActionPipeline::new(&mut store, &host)
        .create_grant(&grant(vec![ActionKind::AddLabel]), NOW)
        .unwrap();

    // Missing claim -> Refused with ClaimInactive
    let mut missing = request("missing-claim", ActionKind::AddLabel);
    missing.claim_id = None;
    let rec = ActionPipeline::new(&mut store, &host)
        .execute(&missing, conditions)
        .unwrap();
    assert_eq!(rec.state, "refused");
    assert_eq!(
        rec.outcome.as_deref(),
        Some(ActionDenial::ClaimInactive.reason())
    );
    assert_eq!(host.sends.get(), 0);

    // Human-initiated action with valid human grant needs no claim
    let mut human_grant = grant(vec![ActionKind::AddLabel]);
    human_grant.id = "human-grant".into();
    human_grant.actor = "person".into();
    ActionPipeline::new(&mut store, &host)
        .create_grant(&human_grant, NOW)
        .unwrap();
    let mut human_req = request("human-action", ActionKind::AddLabel);
    human_req.actors.agent = None;
    human_req.grant_id = Some("human-grant".into());
    human_req.claim_id = None;
    assert_eq!(
        execute(&mut store, &host, &human_req),
        ActionState::Confirmed
    );
    assert_eq!(host.sends.get(), 1);

    // Agent A0 action needs no claim or grant
    let mut a0_req = request("agent-a0", ActionKind::Read);
    a0_req.grant_id = None;
    a0_req.claim_id = None;
    assert_eq!(execute(&mut store, &host, &a0_req), ActionState::Confirmed);
    assert_eq!(host.sends.get(), 2);
}

#[test]
fn agent_actions_supersede_pre_send_on_takeover_claim_expiry_delegation_expiry_and_budget() {
    for case in ["takeover", "claim_expiry", "delegation_expiry", "budget"] {
        let db = Database::new();
        let mut store = db.open();
        let host = Host::default();
        let mut long_grant = grant(vec![ActionKind::AddLabel]);
        long_grant.expires_at_ms = DAY_MS + 10_000;
        ActionPipeline::new(&mut store, &host)
            .create_grant(&long_grant, DAY_MS)
            .unwrap();

        let mut claims = SqliteStore::open_claims(store.path()).unwrap();
        let human = Actor {
            name: "person",
            role: ActorRole::Human,
        };
        let bot = Actor {
            name: "agent",
            role: ActorRole::Agent,
        };
        let work = Work {
            scope: ClaimScope::Incident,
            repository: "Org/Repo".into(),
            target: "27".into(),
        };
        let delegation_expiry = if case == "delegation_expiry" {
            DAY_MS + 50
        } else {
            DAY_MS + 5_000
        };
        let claim_ttl = if case == "claim_expiry" { 30 } else { 5_000 };
        let delegation = Delegation {
            id: format!("del-{case}"),
            agent: "agent".into(),
            work: work.clone(),
            expires_at_ms: delegation_expiry,
            max_attempts: 2,
            limits: Limits {
                money: Some(100),
                minutes: Some(10),
            },
        };
        claims
            .issue_delegation(human, &delegation, || DAY_MS)
            .unwrap();
        let claim = claims
            .claim(bot, &work, &delegation.id, claim_ttl, || DAY_MS)
            .unwrap();

        let mut req = request(&format!("pre-send-{case}"), ActionKind::AddLabel);
        req.claim_id = Some(claim.id);

        let path = store.path().to_owned();
        let del_id = delegation.id.clone();
        let mut reads = 0;
        let rec = ActionPipeline::new(&mut store, &host)
            .execute(&req, |_| {
                reads += 1;
                let mut now_ms = DAY_MS + 10;
                if reads == 4 {
                    match case {
                        "takeover" => {
                            let mut c = SqliteStore::open_claims(&path).unwrap();
                            c.takeover(human, claim.id, 1000, || DAY_MS + 15).unwrap();
                        }
                        "claim_expiry" => {
                            now_ms = DAY_MS + 30;
                        }
                        "delegation_expiry" => {
                            // Claim is still valid past delegation_expiry only if we advance past both,
                            // or we test with a claim whose expires_at_ms > delegation_expiry is impossible
                            // via ClaimStore, so check that advancing clock past delegation_expiry supersedes.
                            now_ms = DAY_MS + 50;
                        }
                        "budget" => {
                            let mut b = BudgetStore::open(&path).unwrap();
                            b.set_credit(
                                "ci",
                                "acct",
                                Credit {
                                    balance: 0,
                                    expires_at_ms: DAY_MS + 5_000,
                                },
                                &[],
                            )
                            .unwrap();
                            let j = b
                                .reserve(
                                    JobRequest {
                                        id: "spend-1",
                                        repository: "org/repo",
                                        provider: "ci",
                                        agent: "agent",
                                        account: "acct",
                                        delegation_id: Some(&del_id),
                                        list_money: Some(100),
                                        minutes: Some(5),
                                        quota_minutes: Some(100),
                                    },
                                    || Ok(DAY_MS + 15),
                                )
                                .unwrap();
                            assert_eq!(j.state, forge_store::budget::JobState::Reserved);
                            b.settle(
                                "spend-1",
                                Cost {
                                    money: 100,
                                    minutes: 5,
                                },
                                100,
                            )
                            .unwrap();
                        }
                        _ => unreachable!(),
                    }
                }
                Ok(ActionConditions {
                    now_ms,
                    permission_allowed: true,
                    policy_allowed: true,
                })
            })
            .unwrap();
        assert_eq!(rec.state, "superseded", "{case}");
        assert_eq!(rec.claim_id, Some(claim.id), "{case}");
        assert_eq!(host.sends.get(), 0, "{case}");
        let expected_reason = match case {
            "takeover" | "claim_expiry" | "delegation_expiry" => {
                ActionDenial::ClaimInactive.reason()
            }
            "budget" => ActionDenial::DelegationBudgetExceeded.reason(),
            _ => unreachable!(),
        };
        assert_eq!(rec.outcome.as_deref(), Some(expected_reason), "{case}");
    }
}

#[test]
fn limit_one_grant_allows_retry_after_not_sent_and_blocks_second_action() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    let mut limit_one = grant(vec![ActionKind::AddLabel]);
    limit_one.rate_limit_count = 1;
    ActionPipeline::new(&mut store, &host)
        .create_grant(&limit_one, NOW)
        .unwrap();
    install_claim(&store, Limits::default());

    // First send fails without applying the host effect; clear failure once read-back confirms NotSent.
    host.fail_send.set(Some(false));
    let first = request("transient-failure", ActionKind::AddLabel);
    let record = ActionPipeline::new(&mut store, &host)
        .execute(&first, |preview| {
            if host.reads.get() == 1 {
                host.fail_send.set(None);
            }
            conditions(preview)
        })
        .unwrap();
    assert_eq!(
        ActionState::parse(&record.state),
        Some(ActionState::Confirmed)
    );
    assert_eq!(host.sends.get(), 2);
    assert_eq!(host.reads.get(), 1);
    assert_eq!(&*host.labels.borrow(), &["ready"]);

    // A second distinct action must still be refused for hitting the grant rate limit.
    let second = request("second-distinct", ActionKind::AddLabel);
    let refused = ActionPipeline::new(&mut store, &host)
        .execute(&second, conditions)
        .unwrap();
    assert_eq!(
        ActionState::parse(&refused.state),
        Some(ActionState::Refused)
    );
    assert_eq!(refused.outcome.as_deref(), Some("grant rate limit reached"));
    assert_eq!(host.sends.get(), 2);
}

#[test]
fn limit_one_grant_blocks_while_unconfirmed_and_releases_after_not_sent() {
    let db = Database::new();
    let mut store = db.open();
    let host = Host::default();
    let mut limit_one = grant(vec![ActionKind::AddLabel]);
    limit_one.rate_limit_count = 1;
    ActionPipeline::new(&mut store, &host)
        .create_grant(&limit_one, NOW)
        .unwrap();
    install_claim(&store, Limits::default());

    // First action fails send (unapplied) and fails read-back, remaining Unconfirmed.
    host.fail_send.set(Some(false));
    host.fail_read_back.set(true);
    let first = request("unconfirmed-first", ActionKind::AddLabel);
    assert_eq!(execute(&mut store, &host, &first), ActionState::Unconfirmed);
    assert_eq!(host.sends.get(), 1);
    assert_eq!(host.reads.get(), 1);

    // While the first action is Unconfirmed, a second distinct action is refused for rate limit.
    let blocked = request("blocked-while-unconfirmed", ActionKind::AddLabel);
    let refused = ActionPipeline::new(&mut store, &host)
        .execute(&blocked, conditions)
        .unwrap();
    assert_eq!(
        ActionState::parse(&refused.state),
        Some(ActionState::Refused)
    );
    assert_eq!(refused.outcome.as_deref(), Some("grant rate limit reached"));
    assert_eq!(host.sends.get(), 1);

    // Once read-back succeeds and confirms absence (and retry also fails unapplied), first ends NotSent.
    host.fail_read_back.set(false);
    assert_eq!(execute(&mut store, &host, &first), ActionState::NotSent);
    assert_eq!(host.sends.get(), 2);
    assert_eq!(host.reads.get(), 3);
    assert!(host.labels.borrow().is_empty());

    // With the first action proven NotSent, a new distinct action can now use the grant quota.
    host.fail_send.set(None);
    let second = request("allowed-after-not-sent", ActionKind::AddLabel);
    assert_eq!(execute(&mut store, &host, &second), ActionState::Confirmed);
    assert_eq!(host.sends.get(), 3);
    assert_eq!(&*host.labels.borrow(), &["ready"]);
}
