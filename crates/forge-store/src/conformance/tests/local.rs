use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::super::{BackendInfo, Fault, FilesFixture, RecordsFixture};
use crate::roles::{FileDigest, FileStore, RecordsStore};
use crate::{
    DerivedRecord, FilesystemFileStore, ObservationInput, RecordKind, SqliteStore, StoreError,
    ViewMeta, WriteBoundary,
};

pub struct Root(pub PathBuf);
impl Root {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "sup-conformance-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("cannot create test namespace: {err}"),
            }
        }
    }
    fn kill_at(&self, operation: Value) -> Result<(), StoreError> {
        let ready = self.0.join("ready");
        if ready.exists() {
            fs::remove_file(&ready)?;
        }
        fs::write(self.0.join("operation.json"), operation.to_string())?;
        let child = Command::new(std::env::current_exe()?)
            .args(["--ignored", "--exact", "conformance::tests::process_worker"])
            .env("SUP_STORAGE_CONFORMANCE_ROOT", &self.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut child = Process(child);
        let start = Instant::now();
        while !ready.exists() {
            if child.0.try_wait()?.is_some() {
                return Err(failure("writer exited before the requested checkpoint"));
            }
            if start.elapsed() > Duration::from_secs(15) {
                return Err(failure("writer did not reach the checkpoint"));
            }
            std::thread::park_timeout(Duration::from_millis(5));
        }
        child.0.kill()?;
        child.0.wait()?;
        Ok(())
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn failure(message: &str) -> StoreError {
    StoreError::Backend {
        backend: "conformance-driver".into(),
        message: message.into(),
    }
}
fn connection_info(name: &str, conn: &rusqlite::Connection) -> BackendInfo {
    let journal: String = conn
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    let synchronous: i64 = conn
        .pragma_query_value(None, "synchronous", |r| r.get(0))
        .unwrap();
    let foreign_keys: i64 = conn
        .pragma_query_value(None, "foreign_keys", |r| r.get(0))
        .unwrap();
    BackendInfo {
        name: name.into(),
        version: rusqlite::version().into(),
        settings: vec![format!(
            "journal_mode={journal}; synchronous={synchronous}; foreign_keys={foreign_keys}"
        )],
    }
}
pub fn sqlite_info(name: &str, path: &Path) -> BackendInfo {
    connection_info(name, &rusqlite::Connection::open(path).unwrap())
}
pub struct LocalRecords(pub Root);
impl LocalRecords {
    pub fn new() -> Self {
        Self(Root::new())
    }
    fn path(&self) -> PathBuf {
        self.0.0.join("records.db")
    }
}
impl RecordsFixture for LocalRecords {
    fn info(&self) -> BackendInfo {
        let store = SqliteStore::open(self.path()).unwrap();
        connection_info("sqlite", &store.conn)
    }
    fn open(&self) -> Result<Box<dyn RecordsStore>, StoreError> {
        Ok(Box::new(SqliteStore::open(self.path())?))
    }
    fn interrupt_append(&self, input: &ObservationInput, fault: Fault) -> Result<(), StoreError> {
        match fault {
            Fault::KillPrepared | Fault::KillDurable => self.0.kill_at(json!({"kind":"append","boundary":if fault == Fault::KillPrepared {"prepared"} else {"durable"},"input":observation(input)})),
            Fault::DropConnection => {
                let mut store = SqliteStore::open(self.path())?;
                let result = store.append_traced(input, |stage| {
                    if stage == WriteBoundary::Prepared { Err(StoreError::Io(io::Error::from(io::ErrorKind::ConnectionAborted))) } else { Ok(()) }
                });
                drop(store);
                if result.is_err() { Ok(()) } else { Err(failure("connection interruption did not fail the write")) }
            }
            Fault::StorageFull => {
                let mut store = SqliteStore::open(self.path())?;
                let pages: i64 = store.conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
                store.conn.pragma_update(None, "max_page_count", pages)?;
                match store.append_observation(input) {
                    Err(StoreError::DiskFull { .. }) => Ok(()),
                    _ => Err(failure("SQLite page limit did not reject the write as disk full")),
                }
            }
        }
    }
    fn interrupt_commit(
        &self,
        expected: &ViewMeta,
        next: &ViewMeta,
        rows: &[DerivedRecord],
    ) -> Result<(), StoreError> {
        self.0.kill_at(json!({"kind":"commit", "boundary":"prepared","expected":meta(expected),"next":meta(next),"rows":rows.iter().map(|r|json!({"id":r.id,"source_seq":r.source_seq,"payload":r.payload})).collect::<Vec<_>>()}))
    }
    fn restore(&self) -> Result<(), StoreError> {
        let backup = self.0.0.join("backup.db");
        let conn = rusqlite::Connection::open(self.path())?;
        conn.execute("VACUUM main INTO ?1", [backup.to_string_lossy().as_ref()])?;
        drop(conn);
        fs::rename(self.path(), self.0.0.join("before-restore.db"))?;
        for suffix in ["-wal", "-shm"] {
            let sidecar = self.0.0.join(format!("records.db{suffix}"));
            match fs::remove_file(&sidecar) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        fs::copy(backup, self.path())?;
        Ok(())
    }
}

pub struct LocalFiles(pub Root);
impl LocalFiles {
    pub fn new() -> Self {
        Self(Root::new())
    }
    fn path(&self) -> PathBuf {
        self.0.0.join("files")
    }
}
impl FilesFixture for LocalFiles {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            name: "filesystem".into(),
            version: format!("forge-store-filesystem/{}", env!("CARGO_PKG_VERSION")),
            settings: vec![format!(
                "{}; same-directory hard-link publication; sync_all",
                std::env::consts::OS
            )],
        }
    }
    fn open(&self) -> Result<Box<dyn FileStore>, StoreError> {
        Ok(Box::new(FilesystemFileStore::open(self.path())?))
    }
    fn interrupt_put(&self, bytes: &[u8], fault: Fault) -> Result<(), StoreError> {
        match fault {
            Fault::KillPrepared | Fault::KillDurable => self.0.kill_at(json!({"kind":"file","boundary":if fault == Fault::KillPrepared {"prepared"} else {"durable"},"bytes":bytes})),
            Fault::DropConnection | Fault::StorageFull => {
                let files = FilesystemFileStore::open(self.path())?;
                let result = files.put_traced(bytes, |stage| {
                    if stage != WriteBoundary::Prepared { return Ok(()); }
                    Err(if fault == Fault::StorageFull { StoreError::DiskFull { message:"injected at staged publication boundary".into() } }
                        else { StoreError::Io(io::Error::from(io::ErrorKind::BrokenPipe)) })
                });
                if result.is_err() { Ok(()) } else { Err(failure("file interruption did not fail the write")) }
            }
        }
    }
    fn restore(&self) -> Result<(), StoreError> {
        let backup = self.0.0.join("backup-files");
        fs::create_dir(&backup)?;
        for entry in fs::read_dir(self.path())? {
            let entry = entry?;
            if entry
                .file_name()
                .to_string_lossy()
                .parse::<FileDigest>()
                .is_ok()
            {
                fs::copy(entry.path(), backup.join(entry.file_name()))?;
            }
        }
        fs::rename(self.path(), self.0.0.join("before-restore-files"))?;
        fs::rename(backup, self.path())?;
        Ok(())
    }
    fn corrupt(&self, digest: &FileDigest) -> Result<(), StoreError> {
        fs::write(self.path().join(digest.as_str()), b"corrupted")?;
        Ok(())
    }
}

fn meta(value: &ViewMeta) -> Value {
    json!({"view_version":value.view_version,"last_observation_seq":value.last_observation_seq})
}
fn parse_meta(value: &Value) -> ViewMeta {
    ViewMeta {
        view_version: value["view_version"].as_u64().unwrap() as u32,
        last_observation_seq: value["last_observation_seq"].as_i64().unwrap(),
    }
}
fn observation(input: &ObservationInput) -> Value {
    json!({"provider":input.provider,"instance":input.instance,"account":input.account,"native_id":input.native_id,"observed_at_ms":input.observed_at_ms,"occurred_at_ms":input.occurred_at_ms,"payload_digest":input.payload_digest,"payload":input.payload})
}
fn parse_observation(value: &Value) -> ObservationInput {
    let text = |key| value[key].as_str().unwrap().to_owned();
    ObservationInput {
        provider: text("provider"),
        instance: text("instance"),
        account: text("account"),
        native_id: text("native_id"),
        observed_at_ms: value["observed_at_ms"].as_i64().unwrap(),
        occurred_at_ms: value["occurred_at_ms"].as_i64().unwrap(),
        payload_digest: text("payload_digest"),
        payload: text("payload"),
    }
}
pub fn worker(root: &Path) {
    let operation: Value =
        serde_json::from_slice(&fs::read(root.join("operation.json")).unwrap()).unwrap();
    let checkpoint = |stage| {
        let name = if stage == WriteBoundary::Prepared {
            "prepared"
        } else {
            "durable"
        };
        if operation["boundary"] == name {
            fs::write(root.join("ready"), b"ready").unwrap();
            loop {
                std::thread::park_timeout(Duration::from_secs(1));
            }
        }
        Ok(())
    };
    match operation["kind"].as_str().unwrap() {
        "append" => {
            SqliteStore::open(root.join("records.db"))
                .unwrap()
                .append_traced(&parse_observation(&operation["input"]), checkpoint)
                .unwrap();
        }
        "commit" => {
            let rows: Vec<_> = operation["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| DerivedRecord {
                    kind: RecordKind::Repository,
                    id: r["id"].as_str().unwrap().into(),
                    source_seq: r["source_seq"].as_i64().unwrap(),
                    payload: r["payload"].as_str().unwrap().into(),
                })
                .collect();
            SqliteStore::open(root.join("records.db"))
                .unwrap()
                .commit_traced(
                    Some(&parse_meta(&operation["expected"])),
                    &parse_meta(&operation["next"]),
                    &rows,
                    checkpoint,
                )
                .unwrap();
        }
        "file" => {
            let bytes: Vec<u8> = operation["bytes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| b.as_u64().unwrap() as u8)
                .collect();
            FilesystemFileStore::open(root.join("files"))
                .unwrap()
                .put_traced(&bytes, checkpoint)
                .unwrap();
        }
        _ => panic!("unknown test operation"),
    }
}
