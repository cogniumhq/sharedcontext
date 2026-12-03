//! Where segments go: put/get by key, plus a digest. [`LocalDirSink`] (a directory, fsync'd) and
//! [`ObjectStoreSink`] (any `object_store` backend — S3-compatible buckets through the store's
//! `s3` feature, local files, memory). Keys are relative (`arc-0000000001.parquet`); the sink owns
//! its root or prefix.

use crate::retention::RetentionError;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// What a `put` stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectInfo {
    pub key: String,
    pub len: u64,
    /// Hex sha256 of the stored bytes.
    pub sha256: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Segment storage. `put` returns only once the object is durable (a local sink fsyncs; an
/// object store acknowledges the PUT); it replaces an existing object atomically (readers see the
/// old or the new bytes, never a mix). `get` returns `None` for a missing key.
pub trait SegmentSink: Send + Sync {
    /// A short description for reports (`dir:/path`, `object_store:<display>/prefix`).
    fn describe(&self) -> String;
    fn put(&self, key: &str, bytes: &[u8]) -> Result<ObjectInfo, RetentionError>;
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, RetentionError>;
    /// Keys under the sink's root/prefix, sorted.
    fn list(&self) -> Result<Vec<String>, RetentionError>;
    /// Remove an object; a missing key is not an error.
    fn delete(&self, key: &str) -> Result<(), RetentionError>;
    /// The digest a `put` reports and a reader checks (sha256, hex).
    fn digest(&self, bytes: &[u8]) -> String {
        sha256_hex(bytes)
    }
}

fn check_key(key: &str) -> Result<(), RetentionError> {
    let ok = !key.is_empty() && !key.starts_with('/') && !key.contains('\\') && key.split('/').all(|p| !p.is_empty() && p != "." && p != "..");
    if ok {
        Ok(())
    } else {
        Err(RetentionError::Sink(format!("bad key {key:?}")))
    }
}

/// A local directory. `put` writes `<key>.tmp`, fsyncs it, renames it over `<key>` and fsyncs the
/// directory, so a crash leaves either the old object, the new one, or a `.tmp` that `list`
/// ignores and the next `put` overwrites.
pub struct LocalDirSink {
    root: PathBuf,
}

impl LocalDirSink {
    pub fn new(root: impl Into<PathBuf>) -> Result<LocalDirSink, RetentionError> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        Ok(LocalDirSink { root })
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    fn path(&self, key: &str) -> Result<PathBuf, RetentionError> {
        check_key(key)?;
        Ok(self.root.join(key))
    }
}

fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

impl SegmentSink for LocalDirSink {
    fn describe(&self) -> String {
        format!("dir:{}", self.root.display())
    }
    fn put(&self, key: &str, bytes: &[u8]) -> Result<ObjectInfo, RetentionError> {
        let path = self.path(key)?;
        let dir = path.parent().unwrap_or(&self.root).to_path_buf();
        std::fs::create_dir_all(&dir)?;
        let tmp = path.with_file_name(format!("{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("obj")));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        fsync_dir(&dir)?;
        Ok(ObjectInfo { key: key.to_string(), len: bytes.len() as u64, sha256: self.digest(bytes) })
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, RetentionError> {
        match std::fs::read(self.path(key)?) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn list(&self) -> Result<Vec<String>, RetentionError> {
        let mut out = vec![];
        let mut stack = vec![self.root.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d)? {
                let e = e?;
                let p = e.path();
                if e.file_type()?.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|x| x.to_str()) != Some("tmp") {
                    if let Ok(rel) = p.strip_prefix(&self.root) {
                        out.push(rel.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
        out.sort();
        Ok(out)
    }
    fn delete(&self, key: &str) -> Result<(), RetentionError> {
        match std::fs::remove_file(self.path(key)?) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Any `object_store` backend under `prefix`. The trait is synchronous (the archiver is a batch
/// job), so the sink owns a current-thread runtime and blocks on each call: call it from a plain
/// thread (e.g. `spawn_blocking`), never from inside an async task.
pub struct ObjectStoreSink {
    store: Arc<dyn object_store::ObjectStore>,
    prefix: String,
    rt: tokio::runtime::Runtime,
}

impl ObjectStoreSink {
    pub fn new(store: Arc<dyn object_store::ObjectStore>, prefix: impl Into<String>) -> Result<ObjectStoreSink, RetentionError> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        Ok(ObjectStoreSink { store, prefix: prefix.into().trim_matches('/').to_string(), rt })
    }
    fn path(&self, key: &str) -> Result<object_store::path::Path, RetentionError> {
        check_key(key)?;
        Ok(object_store::path::Path::from(if self.prefix.is_empty() { key.to_string() } else { format!("{}/{}", self.prefix, key) }))
    }
}

fn os_err(e: object_store::Error) -> RetentionError {
    RetentionError::Sink(e.to_string())
}

impl SegmentSink for ObjectStoreSink {
    fn describe(&self) -> String {
        format!("object_store:{}/{}", self.store, self.prefix)
    }
    fn put(&self, key: &str, bytes: &[u8]) -> Result<ObjectInfo, RetentionError> {
        use object_store::ObjectStoreExt;
        let path = self.path(key)?;
        let payload = object_store::PutPayload::from(bytes::Bytes::copy_from_slice(bytes));
        self.rt.block_on(self.store.put(&path, payload)).map_err(os_err)?;
        Ok(ObjectInfo { key: key.to_string(), len: bytes.len() as u64, sha256: self.digest(bytes) })
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, RetentionError> {
        use object_store::ObjectStoreExt;
        let path = self.path(key)?;
        self.rt.block_on(async {
            match self.store.get(&path).await {
                Ok(r) => Ok(Some(r.bytes().await.map_err(os_err)?.to_vec())),
                Err(object_store::Error::NotFound { .. }) => Ok(None),
                Err(e) => Err(os_err(e)),
            }
        })
    }
    fn list(&self) -> Result<Vec<String>, RetentionError> {
        use futures::TryStreamExt;
        let prefix = if self.prefix.is_empty() { None } else { Some(object_store::path::Path::from(self.prefix.as_str())) };
        let metas: Vec<object_store::ObjectMeta> = self.rt.block_on(self.store.list(prefix.as_ref()).try_collect()).map_err(os_err)?;
        let strip = if self.prefix.is_empty() { String::new() } else { format!("{}/", self.prefix) };
        let mut out: Vec<String> = metas.into_iter().map(|m| m.location.to_string()).filter_map(|l| l.strip_prefix(&strip).map(String::from).or(if strip.is_empty() { Some(l) } else { None })).collect();
        out.sort();
        Ok(out)
    }
    fn delete(&self, key: &str) -> Result<(), RetentionError> {
        use object_store::ObjectStoreExt;
        let path = self.path(key)?;
        match self.rt.block_on(self.store.delete(&path)) {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(os_err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise(s: &dyn SegmentSink) {
        assert_eq!(s.get("a.jsonl").unwrap(), None);
        let info = s.put("a.jsonl", b"one\n").unwrap();
        assert_eq!(info.len, 4);
        assert_eq!(info.sha256, sha256_hex(b"one\n"));
        assert_eq!(s.get("a.jsonl").unwrap().as_deref(), Some(&b"one\n"[..]));
        s.put("a.jsonl", b"two\n").unwrap();
        assert_eq!(s.get("a.jsonl").unwrap().as_deref(), Some(&b"two\n"[..]), "put replaces");
        s.put("b.manifest.json", b"{}").unwrap();
        assert_eq!(s.list().unwrap(), vec!["a.jsonl".to_string(), "b.manifest.json".to_string()]);
        s.delete("a.jsonl").unwrap();
        s.delete("a.jsonl").unwrap();
        assert_eq!(s.list().unwrap(), vec!["b.manifest.json".to_string()]);
        assert!(s.put("../x", b"").is_err() && s.put("/x", b"").is_err() && s.put("", b"").is_err());
    }

    #[test]
    fn local_dir_sink() {
        let tmp = tempfile::tempdir().unwrap();
        let s = LocalDirSink::new(tmp.path().join("arch")).unwrap();
        exercise(&s);
        // a crash mid-put leaves a .tmp that list ignores
        std::fs::write(tmp.path().join("arch/c.jsonl.tmp"), b"torn").unwrap();
        assert_eq!(s.list().unwrap(), vec!["b.manifest.json".to_string()]);
    }

    #[test]
    fn object_store_sink_in_memory() {
        let s = ObjectStoreSink::new(Arc::new(object_store::memory::InMemory::new()), "tenant-a/archive").unwrap();
        exercise(&s);
        assert!(s.describe().contains("tenant-a/archive"));
    }
}
