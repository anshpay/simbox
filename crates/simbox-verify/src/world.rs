use crate::{Error, Result, invalid};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};
use tempfile::TempDir;

const MAX_FILE: u64 = 1024 * 1024 * 1024;
const MAX_INPUT: u64 = 16 * 1024 * 1024;

pub(crate) fn regular(path: &Path) -> Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    let f = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| invalid(format!("{}: {e}", path.display())))?,
    );
    if !f.metadata()?.is_file() {
        return Err(invalid(format!(
            "expected a regular file at {}",
            path.display()
        )));
    }
    if f.metadata()?.len() > MAX_FILE {
        return Err(invalid("file exceeds 1 GiB"));
    }
    Ok(f)
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    regular(path)?.take(MAX_INPUT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err(invalid(format!("{} exceeds 16 MiB", path.display())));
    }
    Ok(bytes)
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    crate::parse_json(&read(path)?)
        .and_then(|value| Ok(serde_json::from_value(value)?))
        .map_err(|e| invalid(format!("{}: {e}", path.display())))
}

pub fn file_sha256(path: &Path) -> Result<String> {
    let mut hash = Sha256::new();
    let mut input = regular(path)?.take(MAX_FILE + 1);
    let mut block = [0; 32 * 1024];
    loop {
        crate::runner::check_cancelled()?;
        let n = input.read(&mut block)?;
        if n == 0 {
            break;
        }
        if input.limit() == 0 {
            return Err(invalid("file exceeds 1 GiB"));
        }
        hash.update(&block[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}

pub(crate) fn check_pin(label: &str, expected: &str, actual: &str) -> Result<()> {
    if expected != actual {
        return Err(invalid(format!(
            "{label} SHA-256 mismatch, expected {expected}, found {actual}"
        )));
    }
    Ok(())
}

pub(crate) use simbox_world::world::home;

// Inspect every input before a copy or a SQLite WAL read can create scratch
// directories. The nearest existing ancestor resolves symlinks and ".." even
// when SIMBOX_HOME itself has not been created yet.
pub(crate) fn outside_world(root: &Path, parent: &Path) -> Result<()> {
    for ancestor in std::path::absolute(parent)?.ancestors() {
        match ancestor.canonicalize() {
            Ok(path) if path.starts_with(root) => {
                return Err(invalid("SIMBOX_HOME storage must be outside input worlds"));
            }
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Creating a missing component before a parent traversal
                // can leave a directory behind, even on a later refusal.
                if ancestor.file_name().is_none() {
                    return Err(invalid("unresolved parent traversal in SIMBOX_HOME"));
                }
            }
            Err(e) => return Err(Error::World("resolve storage ancestor", e)),
        }
    }
    Err(invalid("cannot resolve SIMBOX_HOME"))
}

pub(crate) fn scratch() -> Result<TempDir> {
    let parent = home()
        .map(|path| path.join("verify"))
        .ok_or_else(|| invalid("set SIMBOX_HOME for temporary worlds"))?;
    // The run can contain a complete copy of a database, WAL and trace.
    // Set permissions at creation, even when an existing parent is public.
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)?;
    Ok(tempfile::Builder::new()
        .prefix("run-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent.canonicalize()?)?)
}

#[derive(PartialEq, Clone, Copy, Debug)]
pub(crate) enum Entry {
    Dir,
    File(u64),
}

pub(crate) struct World {
    pub root: PathBuf,
    pub entries: BTreeMap<String, Entry>,
}

impl World {
    pub fn open(path: &Path) -> Result<Self> {
        if !fs::symlink_metadata(path)?.is_dir() {
            return Err(invalid(format!(
                "expected world directory at {}",
                path.display()
            )));
        }
        let mut world = Self {
            root: path.canonicalize()?,
            entries: BTreeMap::new(),
        };
        if let Some(home) = home() {
            outside_world(&world.root, &home.join("verify"))?;
        }
        world.visit(Path::new(""), 0)?;
        let size = world
            .entries
            .values()
            .map(|e| match e {
                Entry::Dir => 0,
                Entry::File(n) => *n,
            })
            .sum::<u64>();
        if size > 4 * MAX_FILE {
            return Err(invalid("world exceeds 4 GiB"));
        }
        Ok(world)
    }

    fn visit(&mut self, relative: &Path, depth: u32) -> Result<()> {
        if depth > 128 {
            return Err(invalid("world exceeds 128 levels"));
        }
        for child in fs::read_dir(self.root.join(relative))? {
            crate::runner::check_cancelled()?;
            let child = child?;
            let rel = relative.join(child.file_name());
            let name = rel
                .to_str()
                .ok_or_else(|| invalid("non-UTF-8 world path"))?;
            let meta = fs::symlink_metadata(child.path())?;
            let entry = if meta.is_dir() {
                self.visit(&rel, depth + 1)?;
                Entry::Dir
            } else if meta.is_file() {
                if meta.len() > MAX_FILE {
                    return Err(invalid(format!("{name} exceeds 1 GiB")));
                }
                Entry::File(meta.len())
            } else {
                return Err(invalid(format!("symlink or special file in world: {name}")));
            };
            self.entries.insert(name.to_owned(), entry);
            if self.entries.len() > 250_000 {
                return Err(invalid("too many world entries"));
            }
        }
        Ok(())
    }

    pub fn file(&self, name: &str) -> Result<PathBuf> {
        if !Path::new(name)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
            || !matches!(self.entries.get(name), Some(Entry::File(_)))
        {
            return Err(invalid(format!("missing or invalid world file: {name}")));
        }
        Ok(self.root.join(name))
    }

    pub fn digest(&self) -> Result<String> {
        let mut hash = Sha256::new();
        hash.update(b"simbox-world-v1\0");
        for (name, entry) in &self.entries {
            crate::runner::check_cancelled()?;
            hash.update((name.len() as u64).to_be_bytes());
            hash.update(name.as_bytes());
            match entry {
                Entry::Dir => hash.update(b"d"),
                Entry::File(_) => {
                    hash.update(b"f");
                    hash.update(file_sha256(&self.root.join(name))?);
                }
            }
        }
        Ok(hex::encode(hash.finalize()))
    }

    pub fn copy_to(&self, dest: &Path) -> Result<()> {
        if dest.starts_with(&self.root) {
            return Err(invalid("SIMBOX_HOME must be outside the starting world"));
        }
        fs::create_dir(dest)?;
        let mut bytes = 0u64;
        for entry in self.entries.values() {
            if let Entry::File(size) = entry {
                bytes = bytes.saturating_add(*size);
            }
        }
        check_space(dest, bytes)?;
        for (name, entry) in &self.entries {
            crate::runner::check_cancelled()?;
            let out = dest.join(name);
            match entry {
                Entry::Dir => fs::create_dir(out)?,
                Entry::File(_) => copy_file(&self.root.join(name), &out)?,
            }
        }
        Ok(())
    }
}

pub(crate) fn check_space(dest: &Path, bytes: u64) -> Result<()> {
    let space = rustix::fs::statvfs(dest).map_err(io::Error::from)?;
    if space.f_bavail.saturating_mul(space.f_frsize) < bytes.saturating_add(1024 * 1024) {
        return Err(invalid("insufficient space for world copy"));
    }
    Ok(())
}

pub(crate) fn copy_file(from: &Path, to: &Path) -> Result<()> {
    let mut input = regular(from)?;
    let mut output = File::create_new(to)?;
    // Retain kernel-assisted copies while bounding the interval between
    // cancellation checks, including copies of SQLite WAL snapshots.
    let mut remaining = MAX_FILE + 1;
    loop {
        crate::runner::check_cancelled()?;
        let chunk = remaining.min(4 * 1024 * 1024);
        let copied = io::copy(&mut input.by_ref().take(chunk), &mut output)?;
        remaining -= copied;
        if remaining == 0 {
            return Err(invalid("file grew beyond 1 GiB during copy"));
        }
        if copied < chunk {
            break;
        }
    }
    output.set_permissions(fs::Permissions::from_mode(
        (input.metadata()?.permissions().mode() & 0o777) | 0o600,
    ))?;
    Ok(())
}

pub fn world_sha256(path: &Path) -> Result<String> {
    World::open(path)?.digest()
}
