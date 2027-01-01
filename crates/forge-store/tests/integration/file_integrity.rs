use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_store::roles::FileStore;
use forge_store::{FilesystemFileStore, StoreError};

struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "sup-file-integrity-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn valid_ranges_cover_buffer_boundaries_and_extreme_offsets() {
    let root = Root::new();
    let store = FilesystemFileStore::open(&root.0).unwrap();
    let bytes: Vec<_> = (0..150_001).map(|i| (i % 251) as u8).collect();
    let digest = store.put_once(&bytes).unwrap();
    assert_eq!(store.get(&digest).unwrap(), bytes);
    for (offset, len) in [
        (0, 0),
        (0, 1),
        (65_530, 32),
        (65_536, 1),
        (150_000, 100),
        (150_001, 1),
        (150_002, u64::MAX),
        (u64::MAX, u64::MAX),
        (1, u64::MAX),
    ] {
        let start = offset.min(bytes.len() as u64) as usize;
        let end = offset.saturating_add(len).min(bytes.len() as u64) as usize;
        assert_eq!(
            store.read_range(&digest, offset, len).unwrap(),
            bytes[start..end],
            "offset={offset}, len={len}"
        );
    }
    assert!(store.verify_checksum(&digest).unwrap());
    assert_eq!(fs::read(root.0.join(digest.as_str())).unwrap(), bytes);
}

#[test]
fn damaged_objects_are_never_returned_even_outside_the_requested_range() {
    let root = Root::new();
    let store = FilesystemFileStore::open(&root.0).unwrap();
    let original = vec![b'a'; 150_001];
    let digest = store.put_once(&original).unwrap();
    let path = root.0.join(digest.as_str());
    let mut damaged_before = original.clone();
    damaged_before[0] = b'b';
    let mut damaged_after = original.clone();
    damaged_after[150_000] = b'b';
    let mut extended = original.clone();
    extended.push(b'b');
    for damaged in [
        damaged_before,
        damaged_after,
        extended,
        original[..150_000].to_vec(),
        Vec::new(),
    ] {
        fs::write(&path, &damaged).unwrap();
        assert!(!store.verify_checksum(&digest).unwrap());
        for result in [
            store.get(&digest),
            store.read_range(&digest, 65_530, 32),
            store.read_range(&digest, 0, 0),
            store.read_range(&digest, u64::MAX, 1),
        ] {
            let error = result.unwrap_err();
            assert!(matches!(&error, StoreError::Backend { backend, message }
                if backend == "filesystem" && message.contains("checksum mismatch")));
        }
        // Detection neither repairs nor discards the only remaining evidence.
        assert_eq!(fs::read(&path).unwrap(), damaged);
        assert!(store.put_once(&original).is_err());
    }
}

#[test]
fn empty_objects_verify_and_missing_objects_report_io_errors() {
    let root = Root::new();
    let store = FilesystemFileStore::open(&root.0).unwrap();
    let digest = store.put_once(b"").unwrap();
    assert!(store.get(&digest).unwrap().is_empty());
    assert!(store.read_range(&digest, 0, u64::MAX).unwrap().is_empty());
    assert!(store.verify_checksum(&digest).unwrap());
    fs::remove_file(root.0.join(digest.as_str())).unwrap();
    assert!(store.get(&digest).is_err());
    assert!(store.read_range(&digest, 0, 0).is_err());
    assert!(store.verify_checksum(&digest).is_err());
}
