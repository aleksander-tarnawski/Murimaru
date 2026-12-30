//! State files: text tables tied to a chain. If the chain is another one (in development it restarts
//! often), what was saved is useless and is dropped.

use std::path::{Path, PathBuf};

use mr_node::to_hex;

/// Table on disk.
pub struct Store {
    path: PathBuf,
    header: String,
}

/// Writes in one go: a file is never left half written. Only its owner can read it.
pub fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(&tmp).map_err(fail)?;
    f.write_all(text.as_bytes()).and_then(|()| f.sync_all()).map_err(fail)?;
    std::fs::rename(&tmp, path).map_err(fail)
}

static HELD: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Lock on a data folder: a file `name` locked while the returned value lives.
pub fn lock(dir: &Path, name: &str) -> Result<std::fs::File, String> {
    let path = dir.join(name);
    let file = std::fs::File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    file.try_lock().map_err(|_| {
        t!("the folder {} is already used by another running program: pick another with --data", "la carpeta {} ya la usa otro programa en marcha: elegí otra con --data", dir.display())
    })?;
    HELD.lock().expect("locks").push(name.to_string());
    Ok(file)
}

/// Whether this program ever took the lock `name`.
pub fn held(name: &str) -> bool {
    HELD.lock().expect("locks").iter().any(|n| n == name)
}

impl Store {
    /// Table `path` for the chain with `genesis`.
    pub fn new(path: PathBuf, genesis: &[u8; 32]) -> Store {
        Store { path, header: format!("chain {}", to_hex(genesis)) }
    }

    /// Rows saved for this chain, split into fields.
    pub fn load(&self) -> Result<Vec<Vec<String>>, String> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("{}: {e}", self.path.display())),
        };
        let mut lines = text.lines();
        if lines.next() != Some(self.header.as_str()) {
            return Ok(Vec::new());
        }
        Ok(lines.map(|l| l.split(' ').map(str::to_string).collect()).collect())
    }

    /// Replaces the content.
    pub fn save(&self, rows: impl Iterator<Item = String>) -> Result<(), String> {
        let body: String = rows.map(|r| r + "\n").collect();
        write_private(&self.path, &format!("{}\n{body}", self.header))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_survive_and_belong_to_one_chain() {
        let path = std::env::temp_dir().join(format!("mr-store-{}", std::process::id()));
        let a = Store::new(path.clone(), &[1; 32]);
        assert!(a.load().unwrap().is_empty());
        a.save(["x 1".to_string(), "y 2".to_string()].into_iter()).unwrap();
        assert_eq!(a.load().unwrap(), [["x", "1"], ["y", "2"]]);
        assert!(Store::new(path.clone(), &[2; 32]).load().unwrap().is_empty());
        std::fs::remove_file(path).unwrap();
    }
}
