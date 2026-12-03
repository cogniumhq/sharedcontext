//! Checkpoint files under `<data_dir>/ops/`: written to a temporary file, fsynced, then renamed
//! over the old one, so a crash leaves the old or the new value, never a torn one. The store's
//! format is unchanged. A stale checkpoint only replays (deterministic client ids; marker-first
//! create).

use std::io::Write;
use std::path::{Path, PathBuf};

pub fn ops_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("ops")
}

/// The store's own directory under the data dir.
pub fn store_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("store")
}

/// Read a checkpoint (0 when the file is absent).
pub fn read_checkpoint(data_dir: &Path, name: &str) -> std::io::Result<u64> {
    match std::fs::read_to_string(ops_dir(data_dir).join(name)) {
        Ok(s) => s.trim().parse::<u64>().map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("checkpoint {name}: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// Write a checkpoint durably (write, fsync, rename, fsync the directory).
pub fn write_checkpoint(data_dir: &Path, name: &str, seq: u64) -> std::io::Result<()> {
    write_file(data_dir, name, format!("{seq}\n").as_bytes())
}

/// Write a file under `ops/` durably (write, fsync, rename, fsync the directory).
pub fn write_file(data_dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let dir = ops_dir(data_dir);
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".{name}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, dir.join(name))?;
    std::fs::File::open(&dir)?.sync_all()
}

/// Read a JSON document under `ops/` (`T::default()` when the file is absent).
pub fn read_json<T: serde::de::DeserializeOwned + Default>(data_dir: &Path, name: &str) -> std::io::Result<T> {
    match std::fs::read(ops_dir(data_dir).join(name)) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{name}: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e),
    }
}

/// Write a JSON document under `ops/` durably.
pub fn write_json<T: serde::Serialize>(data_dir: &Path, name: &str, v: &T) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(v).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    write_file(data_dir, name, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoints_round_trip_and_default_to_zero() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read_checkpoint(d.path(), "worker").unwrap(), 0);
        write_checkpoint(d.path(), "worker", 42).unwrap();
        assert_eq!(read_checkpoint(d.path(), "worker").unwrap(), 42);
        write_checkpoint(d.path(), "worker", 43).unwrap();
        assert_eq!(read_checkpoint(d.path(), "worker").unwrap(), 43);
    }
}
