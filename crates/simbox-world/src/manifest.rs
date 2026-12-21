//! The portable kernel index authenticates both the regular files and the
//! local reconstruction metadata (including empty directories and modes).

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Write},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use simbox_kernel::{
    SafeRelPath, Sha256Digest, WorldId,
    manifest::{ArchiveLimits, FileEntry, Manifest as KernelManifest},
};

use crate::{cow, invalid};

pub(crate) const WORLD_LIMIT: u64 = 64 * 1024 * 1024 * 1024;
pub(crate) const MANIFEST_LIMIT: u64 = 32 * 1024 * 1024;
const LIMITS: ArchiveLimits = ArchiveLimits {
    max_members: cow::MAX_ENTRIES + 1,
    max_bytes: WORLD_LIMIT + MANIFEST_LIMIT,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: PathBuf,
    pub mode: u32,
    pub size: u64,
    /// None denotes a directory, including empty directories.
    pub sha256: Option<Sha256Digest>,
}

/// Reconstruction metadata bound by the kernel's canonical simworld.v1 manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub epoch_ms: i64,
    pub metadata: BTreeMap<String, String>,
    pub parent_world_sha256: Option<Sha256Digest>,
    pub entries: Vec<Entry>,
}

fn member(name: &str) -> io::Result<SafeRelPath> {
    SafeRelPath::new(name).map_err(|e| {
        let display = name.strip_prefix("data/").unwrap_or(name);
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{e}: {}", display.escape_default()),
        )
    })
}

pub(crate) struct EncodedManifest {
    metadata: Vec<u8>,
    index: Vec<u8>,
}

impl EncodedManifest {
    pub fn digest(&self) -> Sha256Digest {
        Sha256Digest::of(&self.index)
    }

    pub fn write(self, dir: &File) -> io::Result<()> {
        for (name, bytes) in [
            ("metadata.json", self.metadata),
            ("manifest.json", self.index),
        ] {
            let mut file = cow::create_file(dir, name.as_ref())?;
            file.write_all(&bytes)?;
            cow::set_mode(&file, 0o400)?;
        }
        Ok(())
    }
}

impl Manifest {
    fn index(&self, metadata: &[u8]) -> io::Result<Vec<u8>> {
        if self.format != 1
            || self.entries.len() > cow::MAX_ENTRIES
            || metadata.len() as u64 > MANIFEST_LIMIT
        {
            return Err(invalid("unsupported or oversized snapshot metadata"));
        }
        let sha256 = Sha256Digest::of(metadata);
        let mut files = vec![FileEntry {
            path: member("metadata.json")?,
            bytes: metadata.len() as u64,
            sha256,
        }];
        for entry in &self.entries {
            let path = entry
                .path
                .to_str()
                .ok_or_else(|| invalid("non-UTF-8 path"))?;
            let path = member(&format!("data/{path}"))?;
            if let Some(sha256) = entry.sha256 {
                files.push(FileEntry {
                    path,
                    bytes: entry.size,
                    sha256,
                });
            }
        }
        // The same content and clock yield the same identity in any store.
        let world_id = WorldId::new(sha256.to_string()).map_err(io::Error::other)?;
        let bytes = KernelManifest::World {
            world_id,
            parent_world_sha256: self.parent_world_sha256,
            files,
        }
        .canonical_bytes(LIMITS)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if bytes.len() as u64 > MANIFEST_LIMIT {
            return Err(invalid("manifest too large"));
        }
        Ok(bytes)
    }

    pub(crate) fn encode(&self) -> io::Result<EncodedManifest> {
        let metadata = serde_json::to_vec(self)?;
        let index = self.index(&metadata)?;
        Ok(EncodedManifest { metadata, index })
    }

    pub(crate) fn read(dir: &File, id: Sha256Digest) -> io::Result<Self> {
        let index = read_sealed(dir, "manifest.json")?;
        if Sha256Digest::of(&index) != id {
            return Err(invalid("invalid snapshot digest"));
        }
        let metadata = read_sealed(dir, "metadata.json")?;
        let manifest: Self = serde_json::from_slice(&metadata)?;
        // Rebuild the entire canonical index before using any recorded path.
        if manifest.index(&metadata)? != index {
            return Err(invalid("snapshot metadata does not match manifest"));
        }
        Ok(manifest)
    }
}

fn read_sealed(dir: &File, name: &str) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let file = cow::regular(dir, name.as_ref())?;
    if file.metadata()?.mode() & 0o7777 != 0o400 {
        return Err(invalid("unsealed manifest file"));
    }
    let mut bytes = Vec::new();
    file.take(MANIFEST_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MANIFEST_LIMIT {
        return Err(invalid("manifest too large"));
    }
    Ok(bytes)
}
