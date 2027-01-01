//! Authenticated control-plane HTTP API for Supremal runners.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use forge_core::runner::{
    CacheLookupOutcome, HashedBlobRef, JobResultSubmission, LogChunk, RunnerError,
};
use forge_store::SqliteStore;
use forge_store::runner::{LeaseClaim, RunnerStoreError, wire};
use serde_json::{Value, json};

use crate::api::http::{Fault, Query, Request, Result, decode};
use crate::{claims, views};

pub(crate) const MAX_RUNNER_BODY: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route<'a> {
    Me,
    Lease,
    Renew(&'a str),
    Logs(&'a str),
    Artifacts(&'a str),
    CacheGet(&'a str),
    CachePut(&'a str),
    SubmitResult(&'a str),
}

pub(crate) fn is_runner_path(path: &str) -> bool {
    path == "/api/v1/runner" || path.starts_with("/api/v1/runner/")
}

pub(crate) fn route<'a>(method: &str, path: &'a str) -> Option<Result<Route<'a>>> {
    let tail = path.strip_prefix("/api/v1/runner")?;
    use Route::*;
    let (route, allowed) = match tail {
        "/me" => (Me, "GET"),
        "/lease" => (Lease, "POST"),
        _ => {
            let parts: Vec<_> = tail.strip_prefix('/')?.split('/').collect();
            match parts.as_slice() {
                ["jobs", job_id, "renew"] if !job_id.is_empty() => (Renew(job_id), "POST"),
                ["jobs", job_id, "logs"] if !job_id.is_empty() => (Logs(job_id), "POST"),
                ["jobs", job_id, "artifacts"] if !job_id.is_empty() => (Artifacts(job_id), "POST"),
                ["jobs", job_id, "cache", "get"] if !job_id.is_empty() => {
                    (CacheGet(job_id), "POST")
                }
                ["jobs", job_id, "cache", "put"] if !job_id.is_empty() => {
                    (CachePut(job_id), "POST")
                }
                ["jobs", job_id, "result"] if !job_id.is_empty() => (SubmitResult(job_id), "POST"),
                _ => return Some(Err(Fault::new(404, "not_found", "unknown runner API path"))),
            }
        }
    };
    Some(if method == allowed {
        Ok(route)
    } else {
        Err(Fault::new(
            405,
            "method_not_allowed",
            "method not supported on this path",
        ))
    })
}

pub(crate) fn reply(
    route: Route<'_>,
    db: &Path,
    request: &Request,
    query: Query,
    body: impl FnOnce(usize) -> Result<Value>,
) -> Result<(u16, Value)> {
    query.only(&[])?;
    let token = request
        .header("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
        .ok_or_else(|| Fault::new(401, "invalid_token", "valid runner bearer token required"))?;

    let mut store = SqliteStore::open(db).map_err(Fault::store)?;
    let runner = store
        .authenticate_runner_token(token)
        .map_err(runner_fault)?;
    let now_ms = u64::try_from(claims::now_ms()).unwrap_or(0);

    use Route::*;
    let data = match route {
        Me => wire::runner(&runner),
        Lease => {
            let payload = body(8192)?;
            let duration_ms = payload
                .get("duration_ms")
                .and_then(Value::as_u64)
                .filter(|&ms| ms > 0)
                .ok_or_else(|| Fault::bad_request("positive duration_ms is required"))?;
            let leased = store
                .lease_runner_job(&runner.id, now_ms, duration_ms)
                .map_err(runner_fault)?;
            leased.as_ref().map_or(Value::Null, wire::job)
        }
        Renew(job_id) => {
            let job_id = decode(job_id)?;
            let payload = body(8192)?;
            let fence = required_u64(&payload, "fence")?;
            let duration_ms = required_u64(&payload, "duration_ms")?;
            let spent_cost = payload.get("spent_cost_micro_usd").and_then(Value::as_u64);
            let claim = LeaseClaim {
                job_id: &job_id,
                runner_id: &runner.id,
                fence,
            };
            let lease = store
                .renew_runner_lease_with_spend(claim, now_ms, duration_ms, spent_cost)
                .map_err(runner_fault)?;
            wire::lease(&lease)
        }
        Logs(job_id) => {
            let job_id = decode(job_id)?;
            let payload = body(MAX_RUNNER_BODY)?;
            let fence = required_u64(&payload, "fence")?;
            let stream = payload
                .get("stream")
                .and_then(Value::as_str)
                .and_then(wire::parse_stream)
                .ok_or_else(|| Fault::bad_request("stream must be stdout or stderr"))?;
            let text = payload
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| Fault::bad_request("log text is required"))?;
            let claim = LeaseClaim {
                job_id: &job_id,
                runner_id: &runner.id,
                fence,
            };
            store
                .append_runner_log(
                    claim,
                    now_ms,
                    &LogChunk {
                        stream,
                        text: text.to_owned(),
                    },
                )
                .map_err(runner_fault)?;
            json!({"logged": true})
        }
        Artifacts(job_id) => {
            let job_id = decode(job_id)?;
            let payload = body(MAX_RUNNER_BODY)?;
            let fence = required_u64(&payload, "fence")?;
            let name = payload
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .ok_or_else(|| Fault::bad_request("artifact name is required"))?;
            let sha256 = payload
                .get("sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| Fault::bad_request("artifact sha256 is required"))?;
            let size_bytes = required_u64(&payload, "size_bytes")?;
            let content_b64 = payload
                .get("content_base64")
                .and_then(Value::as_str)
                .ok_or_else(|| Fault::bad_request("content_base64 is required"))?;
            let bytes = BASE64
                .decode(content_b64)
                .map_err(|_| Fault::bad_request("invalid base64 artifact content"))?;
            let reference = HashedBlobRef {
                name: name.to_owned(),
                sha256: sha256.to_owned(),
                size_bytes,
            };
            let claim = LeaseClaim {
                job_id: &job_id,
                runner_id: &runner.id,
                fence,
            };
            let blobs = store.runner_blobs(claim, now_ms).map_err(runner_fault)?;
            blobs
                .write_artifact(&reference, &bytes)
                .map_err(runner_fault)?;
            wire::artifact(&reference)
        }
        CacheGet(job_id) => {
            let job_id = decode(job_id)?;
            let payload = body(8192)?;
            let fence = required_u64(&payload, "fence")?;
            let key = payload
                .get("key")
                .and_then(Value::as_str)
                .filter(|key| !key.is_empty())
                .ok_or_else(|| Fault::bad_request("cache key is required"))?;
            let claim = LeaseClaim {
                job_id: &job_id,
                runner_id: &runner.id,
                fence,
            };
            match store
                .lookup_runner_cache(claim, now_ms, key)
                .map_err(runner_fault)?
            {
                CacheLookupOutcome::Hit(bytes) => json!({
                    "outcome": "hit",
                    "content_base64": BASE64.encode(bytes),
                }),
                CacheLookupOutcome::Miss => json!({"outcome": "miss"}),
                CacheLookupOutcome::CorruptFallbackToMiss => {
                    json!({"outcome": "corrupt_fallback_to_miss"})
                }
            }
        }
        CachePut(job_id) => {
            let job_id = decode(job_id)?;
            let payload = body(MAX_RUNNER_BODY)?;
            let fence = required_u64(&payload, "fence")?;
            let key = payload
                .get("key")
                .and_then(Value::as_str)
                .filter(|key| !key.is_empty())
                .ok_or_else(|| Fault::bad_request("cache key is required"))?;
            let content_b64 = payload
                .get("content_base64")
                .and_then(Value::as_str)
                .ok_or_else(|| Fault::bad_request("content_base64 is required"))?;
            let bytes = BASE64
                .decode(content_b64)
                .map_err(|_| Fault::bad_request("invalid base64 cache content"))?;
            let claim = LeaseClaim {
                job_id: &job_id,
                runner_id: &runner.id,
                fence,
            };
            store
                .put_runner_cache(claim, now_ms, key, &bytes)
                .map_err(runner_fault)?;
            json!({"stored": true})
        }
        SubmitResult(job_id) => {
            let job_id = decode(job_id)?;
            let payload = body(MAX_RUNNER_BODY)?;
            let fence = required_u64(&payload, "fence")?;
            let submission: JobResultSubmission = wire::parse_result(&payload)
                .ok_or_else(|| Fault::bad_request("invalid job result submission"))?;
            let claim = LeaseClaim {
                job_id: &job_id,
                runner_id: &runner.id,
                fence,
            };
            let job = store
                .submit_runner_result(claim, now_ms, submission)
                .map_err(runner_fault)?;
            wire::job(&job)
        }
    };

    Ok((200, views::envelope("runner", true, data)))
}

fn required_u64(payload: &Value, field: &str) -> Result<u64> {
    payload
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| Fault::bad_request("missing or invalid integer field"))
}

fn runner_fault(err: RunnerStoreError) -> Fault {
    match err {
        RunnerStoreError::Store(err) => Fault::store(err),
        RunnerStoreError::Domain(domain) => match domain {
            RunnerError::Unauthorized => {
                Fault::new(401, "unauthorized", "invalid or revoked runner credentials")
            }
            RunnerError::IneligibleRunner => {
                Fault::new(403, "ineligible_runner", "runner is not eligible")
            }
            RunnerError::UnknownRunner | RunnerError::UnknownJob => {
                Fault::new(404, "not_found", "unknown runner or job")
            }
            RunnerError::StaleFence => Fault::new(409, "stale_fence", "stale lease fence"),
            RunnerError::ExpiredLease => Fault::new(409, "expired_lease", "lease expired"),
            RunnerError::WrongRunner => {
                Fault::new(409, "wrong_runner", "lease belongs to another runner")
            }
            RunnerError::InactiveLease => {
                Fault::new(409, "inactive_lease", "job has no active lease")
            }
            RunnerError::BudgetExceeded => Fault::new(
                409,
                "budget_exceeded",
                "job exceeded duration or cost budget",
            ),
            RunnerError::InvalidBlob => {
                Fault::new(400, "invalid_blob", "blob hash or size does not match")
            }
            RunnerError::InvalidDuration => {
                Fault::new(400, "invalid_duration", "invalid lease duration")
            }
            RunnerError::InvalidJob => {
                Fault::new(400, "invalid_job", "invalid job policy or identity")
            }
            RunnerError::DuplicateRunner
            | RunnerError::DuplicateJob
            | RunnerError::InvalidTransition
            | RunnerError::JobNotFinished => {
                Fault::new(409, "runner_conflict", "runner state conflict")
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use forge_core::ci_evidence::ReporterTrust;
    use forge_core::routing::TrustClass;
    use forge_core::runner::{
        ChangeRequest, DEFAULT_MAX_ATTEMPTS, HashedBlobRef, JobBinding, JobBudget, JobOutcome,
        JobSpec, LogStream, RunnerConstraints, RunnerRecord, RunnerStatus, TrunkPolicy,
        resolve_job_policy,
    };
    use forge_store::ci_evidence::CiScope;
    use forge_store::{SqliteStore, sha256_hex};

    use crate::api::Server;
    use crate::runner_client::RunnerClient;

    struct TempDb(PathBuf);

    impl TempDb {
        fn new() -> Self {
            static IDX: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "sup-runner-api-{}-{}",
                std::process::id(),
                IDX.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir.join("runner-api.db"))
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    fn job_spec(id: &str) -> JobSpec {
        let trunk = TrunkPolicy {
            checks: vec!["build".into()],
            trust_class: TrustClass::Untrusted,
            runner: RunnerConstraints {
                platform: "linux".into(),
                arch: "x86_64".into(),
                tools: vec!["cargo".into()],
            },
            budget: JobBudget {
                max_duration_secs: 60,
                max_cost_micro_usd: 100,
            },
            secrets: vec![],
        };
        JobSpec {
            id: id.into(),
            repository: "owner/repo".into(),
            policy: resolve_job_policy(&trunk, &ChangeRequest::default(), false),
            publishes: false,
            protected_approved: false,
            binding: JobBinding {
                provider: Some("supremal".into()),
                instance: Some("local".into()),
                commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                base: "cccccccccccccccccccccccccccccccccccccccc".into(),
                workflow_digest: "sha256:wf-api".into(),
                environment: "linux/x86_64".into(),
            },
            command: None,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }

    #[test]
    fn runner_http_api_authenticates_fences_caches_enforces_budget_and_records_ci_evidence() {
        let db = TempDb::new();
        let mut store = SqliteStore::open(&db.0).unwrap();
        let (_, token) = store
            .register_runner_with_credential(RunnerRecord {
                id: "worker-1".into(),
                status: RunnerStatus::Pending,
                trust_class: TrustClass::Untrusted,
                capabilities: RunnerConstraints {
                    platform: "linux".into(),
                    arch: "x86_64".into(),
                    tools: vec!["cargo".into()],
                },
                credential_digest: None,
            })
            .unwrap();
        store.approve_runner("worker-1").unwrap();
        store.enqueue_runner_job(job_spec("job-http-1")).unwrap();
        store
            .enqueue_runner_job(job_spec("job-http-budget"))
            .unwrap();
        drop(store);

        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &db.0).unwrap();
        let base_url = format!("http://{}", server.local_addr());

        // Invalid token is rejected with 401
        let bad_client = RunnerClient::new(&base_url, "invalid-cred-value").unwrap();
        assert_eq!(bad_client.me().unwrap_err().status, Some(401));

        // Authenticated worker leases, renews, logs, writes cache & artifact, and submits result
        let client = RunnerClient::new(&base_url, &token).unwrap();
        let me = client.me().unwrap();
        assert_eq!(me["id"], "worker-1");
        assert_eq!(me["status"], "approved");

        let leased = client.lease(30_000).unwrap();
        assert_eq!(leased["id"], "job-http-1");
        let fence = leased["lease"]["fence"].as_u64().unwrap();
        assert_eq!(fence, 1);

        // Stale fence is rejected with 409 on renew, cache put, and result submission
        assert_eq!(
            client.renew("job-http-1", 0, 30_000, 1).unwrap_err().status,
            Some(409)
        );
        assert_eq!(
            client
                .put_cache("job-http-1", 0, "k", b"stale")
                .unwrap_err()
                .status,
            Some(409)
        );
        assert_eq!(
            client
                .submit_result("job-http-1", 0, JobOutcome::Passed, &[], 1)
                .unwrap_err()
                .status,
            Some(409)
        );

        // Valid operations succeed
        client.renew("job-http-1", fence, 30_000, 5).unwrap();
        client
            .append_log(
                "job-http-1",
                fence,
                LogStream::Stdout,
                "all checks passed\n",
            )
            .unwrap();
        client
            .put_cache("job-http-1", fence, "cargo-target", b"cached-bytes")
            .unwrap();
        let cache = client
            .get_cache("job-http-1", fence, "cargo-target")
            .unwrap();
        assert_eq!(cache["outcome"], "hit");

        let artifact_bytes = b"verified-artifact";
        let artifact = HashedBlobRef {
            name: "build.log".into(),
            sha256: sha256_hex(artifact_bytes),
            size_bytes: artifact_bytes.len() as u64,
        };
        client
            .upload_artifact("job-http-1", fence, &artifact, artifact_bytes)
            .unwrap();
        let done = client
            .submit_result("job-http-1", fence, JobOutcome::Passed, &[artifact], 10)
            .unwrap();
        assert_eq!(done["status"], "completed");
        assert!(done["ci_result_seq"].is_i64());

        // Second job exceeds cost budget on renewal -> 409 and job marked Failed/Quota
        let second = client.lease(30_000).unwrap();
        assert_eq!(second["id"], "job-http-budget");
        let fence2 = second["lease"]["fence"].as_u64().unwrap();
        let err = client
            .renew("job-http-budget", fence2, 30_000, 500)
            .unwrap_err();
        assert_eq!(err.status, Some(409));
        assert_eq!(err.code.as_deref(), Some("budget_exceeded"));

        // Revoking runner immediately invalidates its bearer credential (401)
        {
            let mut store = SqliteStore::open(&db.0).unwrap();
            let ci = store
                .list_ci_results(CiScope {
                    provider: "supremal",
                    instance: "local",
                    repository: "owner/repo",
                })
                .unwrap();
            assert!(ci.iter().any(|r| {
                r.reporter_trust == ReporterTrust::Trusted
                    && r.conclusion.as_deref() == Some("success")
                    && r.binding.check.as_deref() == Some("build")
            }));
            store.revoke_runner("worker-1").unwrap();
        }
        assert_eq!(client.me().unwrap_err().status, Some(401));
        assert_eq!(client.lease(30_000).unwrap_err().status, Some(401));

        server.shutdown().unwrap();
    }
}
