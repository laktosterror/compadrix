//! In-memory store for tests.

use std::{
    collections::{HashMap, HashSet},
    io::Cursor,
    path::Path,
    sync::Mutex,
};

use compadrix_core::StorePath;

use crate::{NarReader, PathInfo, Store, StoreError};

#[derive(Debug, Default)]
pub struct MemoryStore {
    paths: Mutex<HashMap<StorePath, (PathInfo, Vec<u8>)>>,
    upstream: Mutex<HashSet<StorePath>>,
    roots: Mutex<HashSet<StorePath>>,
    replicated: Mutex<HashSet<StorePath>>,
    used: Mutex<HashSet<StorePath>>,
}

impl MemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pretend `path` is available from every upstream cache.
    pub fn mark_upstream(&self, path: StorePath) {
        if let Ok(mut upstream) = self.upstream.lock() {
            upstream.insert(path);
        }
    }

    /// Paths this store was asked to fetch a copy of.
    #[must_use]
    pub fn replicated(&self) -> HashSet<StorePath> {
        self.replicated
            .lock()
            .map(|r| r.clone())
            .unwrap_or_default()
    }

    /// Paths that currently have a GC root.
    /// Pretend something else on the machine now uses `path`.
    pub fn mark_used(&self, path: &StorePath) {
        if let Ok(mut used) = self.used.lock() {
            used.insert(path.clone());
        }
    }

    #[must_use]
    pub fn roots(&self) -> HashSet<StorePath> {
        self.roots.lock().map(|r| r.clone()).unwrap_or_default()
    }

    /// Insert a path with its NAR bytes. `info.nar_size` is set from `nar`.
    pub fn insert(&self, mut info: PathInfo, nar: Vec<u8>) {
        info.nar_size = nar.len() as u64;
        if let Ok(mut paths) = self.paths.lock() {
            paths.insert(info.path.clone(), (info, nar));
        }
    }
}

impl Store for MemoryStore {
    async fn closure(&self, path: &StorePath) -> Result<Vec<PathInfo>, StoreError> {
        let paths = self
            .paths
            .lock()
            .map_err(|_| StoreError::Parse("poisoned".into()))?;
        let mut out: Vec<PathInfo> = Vec::new();
        let mut todo = vec![path.clone()];
        while let Some(p) = todo.pop() {
            if out.iter().any(|i| i.path == p) {
                continue;
            }
            let (info, _) = paths
                .get(&p)
                .ok_or_else(|| StoreError::NotFound(p.clone()))?;
            todo.extend(info.references.iter().cloned());
            out.push(info.clone());
        }
        Ok(out)
    }

    async fn dump(&self, path: &StorePath) -> Result<NarReader, StoreError> {
        let paths = self
            .paths
            .lock()
            .map_err(|_| StoreError::Parse("poisoned".into()))?;
        let (_, nar) = paths
            .get(path)
            .ok_or_else(|| StoreError::NotFound(path.clone()))?;
        Ok(Box::pin(Cursor::new(nar.clone())))
    }

    async fn add_root(&self, path: &StorePath, _roots_dir: &Path) -> Result<(), StoreError> {
        if let Ok(mut roots) = self.roots.lock() {
            roots.insert(path.clone());
        }
        Ok(())
    }

    async fn remove_root(&self, path: &StorePath, _roots_dir: &Path) -> Result<(), StoreError> {
        if let Ok(mut roots) = self.roots.lock() {
            roots.remove(path);
        }
        Ok(())
    }

    async fn replicate(&self, path: &StorePath, _roots_dir: &Path) -> Result<(), StoreError> {
        if let Ok(mut replicated) = self.replicated.lock() {
            replicated.insert(path.clone());
        }
        Ok(())
    }

    async fn valid_paths(&self, paths: &[StorePath]) -> Result<Vec<StorePath>, StoreError> {
        let known = self
            .paths
            .lock()
            .map_err(|_| StoreError::Parse("poisoned".into()))?;
        Ok(paths
            .iter()
            .filter(|p| known.contains_key(*p))
            .cloned()
            .collect())
    }

    async fn available_in(&self, _cache_url: &str, path: &StorePath) -> Result<bool, StoreError> {
        Ok(self.upstream.lock().is_ok_and(|u| u.contains(path)))
    }

    async fn used_elsewhere(&self, path: &StorePath, _own: &Path) -> Result<bool, StoreError> {
        Ok(self.used.lock().is_ok_and(|u| u.contains(path)))
    }
}
