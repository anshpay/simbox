//! Read only the QCOW2 v2/v3 standard-cluster subset used by Android.
//! See QEMU docs/interop/qcow2.rst (header, snapshots and cluster mapping).
//! The active tree, refcounts and snapshot directory can all change after save.

use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use super::{
    DriverResult, SafeSegment, Sha256Digest, cow, lexical_path, remaining_budget,
    unsupported_checkpoint as invalid,
};

const COPIED: u64 = 1 << 63;
const OFFSET: u64 = 0x00ff_ffff_ffff_fe00;
const ZERO: u64 = 1;
const MAX_PIN_PASSES: usize = 3;

// Fixed-width, big-endian fields. Offsets below are local to the structure.
fn field<const N: usize>(buf: &[u8], at: usize) -> DriverResult<[u8; N]> {
    buf.get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(invalid)
}
fn u32_at(buf: &[u8], at: usize) -> DriverResult<u32> {
    Ok(u32::from_be_bytes(field(buf, at)?))
}
fn u64_at(buf: &[u8], at: usize) -> DriverResult<u64> {
    Ok(u64::from_be_bytes(field(buf, at)?))
}

struct Reader<'a> {
    file: &'a File,
    meta: Metadata,
    deadline: Instant,
}

impl<'a> Reader<'a> {
    fn new(file: &'a File, deadline: Instant) -> DriverResult<Self> {
        let meta = file.metadata()?;
        if meta.nlink() != 1 {
            return Err(invalid());
        }
        Ok(Self {
            file,
            meta,
            deadline,
        })
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> DriverResult<()> {
        remaining_budget(self.deadline, Duration::MAX)?;
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.meta.len())
        {
            return Err(invalid());
        }
        self.file.read_exact_at(buf, offset).map_err(|_| invalid())
    }

    fn header(&self, paired: Option<&Path>) -> DriverResult<Header> {
        let mut h = [0; 104];
        self.read(0, &mut h)?;
        let version = u32_at(&h, 4)?;
        let bits = u32_at(&h, 20)?;
        let size = u64_at(&h, 24)?;
        if &h[..4] != b"QFI\xfb"
            || !matches!(version, 2 | 3)
            || !(9..=21).contains(&bits)
            || size == 0
            || size % 512 != 0
            || u32_at(&h, 32)? != 0
        {
            return Err(invalid());
        }
        let cluster = 1u64 << bits;
        let mut first = vec![0; cluster as usize];
        self.read(0, &mut first)?;
        if first[..h.len()] != h {
            return Err(invalid());
        }
        let start = if version == 3 {
            // No incompatible, compatible or autoclear features (including
            // external data, encryption, compression types and extended L2).
            let length = u32_at(&h, 100)? as usize;
            if h[72..96] != [0; 24]
                || u32_at(&h, 96)? > 6
                || !matches!(length, 104 | 112)
                || first[104..length].iter().any(|&b| b != 0)
            {
                return Err(invalid());
            }
            length
        } else {
            72
        };
        let off = u64_at(&h, 8)?;
        let len = u32_at(&h, 16)? as u64;
        let end = if len == 0 {
            if off != 0 || paired.is_some() {
                return Err(invalid());
            }
            cluster as usize
        } else {
            let expected = paired.ok_or_else(invalid)?;
            if len > 1023
                || off < start as u64
                || off % 8 != 0
                || off.checked_add(len).is_none_or(|end| end > cluster)
            {
                return Err(invalid());
            }
            let name = std::str::from_utf8(&first[off as usize..(off + len) as usize])
                .map_err(|_| invalid())?;
            verify_backing(Path::new(name), expected)?;
            off as usize
        };
        let backing = backing_format(&first[start..end])?;
        if backing.is_some() != paired.is_some() {
            return Err(invalid());
        }
        Ok(Header {
            version,
            cluster,
            size,
            backing,
            count: u32_at(&h, 60)?,
            table: u64_at(&h, 64)?,
        })
    }

    fn find(&self, h: &Header, tag: &SafeSegment) -> DriverResult<Snapshot> {
        h.check_cluster(h.table)?;
        if !(1..=65536).contains(&h.count) {
            return Err(invalid());
        }
        let mut found = None;
        let mut pos = h.table;
        for _ in 0..h.count {
            let mut record = [0; 40];
            self.read(pos, &mut record)?;
            let id_len = u16::from_be_bytes(field(&record, 12)?) as usize;
            let name_len = u16::from_be_bytes(field(&record, 14)?) as usize;
            let extra = u32_at(&record, 36)? as usize;
            if !matches!(extra, 0 | 8 | 16 | 24) || id_len > 1024 || name_len > 1024 {
                return Err(invalid());
            }
            let mut data = vec![0; extra + id_len + name_len];
            self.read(pos + 40, &mut data)?;
            pos = (pos + 40 + data.len() as u64).next_multiple_of(8);
            if pos - h.table > 64 * 1024 * 1024 {
                return Err(invalid());
            }
            let name = &data[extra + id_len..];
            let id = &data[extra..extra + id_len];
            if name.contains(&0) || id.contains(&0) || (id == tag.as_str().as_bytes() && name != id)
            {
                return Err(invalid());
            }
            if name == tag.as_str().as_bytes() {
                if found.is_some() {
                    return Err(invalid());
                }
                found = Some(Snapshot {
                    l1: u64_at(&record, 0)?,
                    entries: u32_at(&record, 8)?,
                    vm_size: if extra >= 8 {
                        u64_at(&data, 0)?
                    } else {
                        u32_at(&record, 32)? as u64
                    },
                    size: if extra >= 16 {
                        u64_at(&data, 8)?
                    } else {
                        h.size
                    },
                });
            }
        }
        found.ok_or_else(invalid)
    }
}

fn verify_backing(path: &Path, expected: &Path) -> DriverResult<()> {
    if path.as_os_str() == expected.file_name().ok_or_else(invalid)? {
        return Ok(());
    }
    if !path.is_absolute() || lexical_path(path)? != expected {
        return Err(invalid());
    }
    // Unlike protobuf metadata, QEMU opens this path. A cancelled prefix
    // (link/..) could jump outside the AVD. Only allow parent steps through
    // directories already traversed with O_NOFOLLOW.
    let parent = expected.parent().ok_or_else(invalid)?;
    let mut prefix = std::path::PathBuf::new();
    for part in path.components() {
        if part == std::path::Component::ParentDir {
            if !parent.starts_with(&prefix) || !prefix.pop() {
                return Err(invalid());
            }
        } else {
            prefix.push(part);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum BackingFormat {
    Raw,
    Qcow2,
}

// Header extensions are padded to eight bytes. Only understand an explicit
// backing format and the descriptive feature-name table.
fn backing_format(mut bytes: &[u8]) -> DriverResult<Option<BackingFormat>> {
    let mut format = None;
    while !bytes.is_empty() {
        let kind = u32_at(bytes, 0)?;
        let length = u32_at(bytes, 4)? as usize;
        bytes = &bytes[8..];
        let value = bytes.get(..length).ok_or_else(invalid)?;
        match kind {
            0 if length == 0 => break,
            0x6803_f857 if length.is_multiple_of(48) => (),
            0xe279_2aca if format.is_none() => {
                format = Some(match value {
                    b"raw" => BackingFormat::Raw,
                    b"qcow2" => BackingFormat::Qcow2,
                    _ => return Err(invalid()),
                })
            }
            _ => return Err(invalid()),
        }
        bytes = bytes
            .get(length.next_multiple_of(8)..)
            .ok_or_else(invalid)?;
    }
    Ok(format)
}

struct Header {
    version: u32,
    cluster: u64,
    size: u64,
    backing: Option<BackingFormat>,
    count: u32,
    table: u64,
}

impl Header {
    fn check_cluster(&self, off: u64) -> DriverResult<()> {
        if off == 0 || off & !OFFSET != 0 || !off.is_multiple_of(self.cluster) {
            return Err(invalid());
        }
        Ok(())
    }
}

struct Snapshot {
    l1: u64,
    entries: u32,
    size: u64,
    vm_size: u64,
}

// QEMU recomputes COPIED on snapshot load and delete. Only allocated
// entries in either table can carry this hint.
fn clear_copied(table: &mut [u8]) -> DriverResult<()> {
    for mapping in table.as_chunks_mut::<8>().0 {
        let value = u64::from_be_bytes(*mapping);
        if value & COPIED != 0 {
            if value & OFFSET == 0 {
                return Err(invalid());
            }
            *mapping = (value & !COPIED).to_be_bytes();
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum L1Digest {
    Normalized,
    Legacy,
}

impl Snapshot {
    fn hash(
        &self,
        r: &Reader<'_>,
        h: &Header,
        hash: &mut Sha256,
        mode: L1Digest,
    ) -> DriverResult<()> {
        h.check_cluster(self.l1)?;
        let coverage = h.cluster * (h.cluster / 8);
        // VM state may occupy mappings beyond the guest disk (Android stores
        // it on cache.img). Walk the entire saved L1, including those entries.
        if self.size != h.size
            || self.entries > 4 * 1024 * 1024
            || u64::from(self.entries)
                < self.size.div_ceil(coverage) + self.vm_size.div_ceil(coverage)
        {
            return Err(invalid());
        }
        hash.update(self.size.to_be_bytes());
        hash.update(self.vm_size.to_be_bytes());
        // QEMU caches this address even when it rewrites the snapshot directory.
        hash.update(self.l1.to_be_bytes());
        hash.update(self.entries.to_be_bytes());
        let mut l1 = vec![0; h.cluster as usize];
        let mut l2 = vec![0; h.cluster as usize];
        let mut data = vec![0; h.cluster as usize];
        let bytes = u64::from(self.entries) * 8;
        for at in (0..bytes).step_by(l1.len()) {
            let n = (bytes - at).min(h.cluster) as usize;
            r.read(self.l1 + at, &mut l1[..n])?;
            if mode == L1Digest::Normalized {
                clear_copied(&mut l1[..n])?;
            }
            hash.update(&l1[..n]);
            for &entry in l1[..n].as_chunks::<8>().0 {
                let pointer = u64::from_be_bytes(entry);
                if pointer == 0 {
                    continue;
                }
                let off = pointer & !COPIED;
                h.check_cluster(off)?;
                r.read(off, &mut l2)?;
                clear_copied(&mut l2)?;
                hash.update(&l2);
                for &mapping in l2.as_chunks::<8>().0 {
                    let value = u64::from_be_bytes(mapping);
                    if value == 0 || (value == ZERO && h.version == 3) {
                        continue;
                    }
                    // A zero cluster with an allocation still owns its bytes.
                    // Leave compressed/reserved bits set for check_cluster.
                    let flags = if h.version == 3 { ZERO } else { 0 };
                    let off = value & !flags;
                    h.check_cluster(off)?;
                    r.read(off, &mut data)?;
                    hash.update(&data);
                }
            }
        }
        Ok(())
    }
}

pub(super) struct PinnedPair {
    path: PathBuf,
    base: File,
    base_meta: Metadata,
    pub(super) overlay_name: String,
    overlay: File,
    overlay_meta: Metadata,
    pub(super) digest: Sha256Digest,
}

impl PinnedPair {
    pub(super) fn pin(
        avd: &File,
        path: &Path,
        base: File,
        base_meta: Metadata,
        tag: &SafeSegment,
        mode: L1Digest,
        deadline: Instant,
    ) -> DriverResult<Self> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(invalid)?;
        let overlay_name = format!("{name}.qcow2");
        let overlay = cow::regular(avd, overlay_name.as_ref())?;
        let backing = Reader::new(&base, deadline)?;
        let (digest, overlay_meta) = stable_digest(&overlay, deadline, |reader| {
            snapshot_digest(reader, &backing, path, tag, mode)
        })?;
        Ok(Self {
            path: path.to_owned(),
            base,
            base_meta,
            overlay_name,
            overlay,
            overlay_meta,
            digest,
        })
    }

    fn overlay_changed(&self, avd: &File) -> DriverResult<bool> {
        let name = self.path.file_name().ok_or_else(invalid)?;
        cow::ensure_owned(avd, name, &self.base)?;
        cow::ensure_owned(avd, self.overlay_name.as_ref(), &self.overlay)?;
        if changed(&self.base, &self.base_meta)? {
            return Err(invalid());
        }
        changed(&self.overlay, &self.overlay_meta)
    }
}

fn changed(file: &File, before: &Metadata) -> DriverResult<bool> {
    let after = file.metadata()?;
    if before.nlink() != 1
        || after.nlink() != 1
        || before.dev() != after.dev()
        || before.ino() != after.ino()
    {
        return Err(invalid());
    }
    Ok(before.len() != after.len() || before.modified()? != after.modified()?)
}

// A later hash can outlast an earlier pair's validation. Only accept a full
// metadata pass with no intervening rehash of any saved tree.
pub(super) fn verify_pairs(
    avd: &File,
    pairs: &mut [(&SafeSegment, PinnedPair)],
    mode: L1Digest,
    deadline: Instant,
) -> DriverResult<()> {
    for pass in 0..=MAX_PIN_PASSES {
        let mut dirty = Vec::new();
        for (tag, pair) in pairs.iter_mut() {
            remaining_budget(deadline, Duration::MAX)?;
            if pair.overlay_changed(avd)? {
                dirty.push((*tag, pair));
            }
        }
        remaining_budget(deadline, Duration::MAX)?;
        if dirty.is_empty() {
            return Ok(());
        }
        if pass == MAX_PIN_PASSES {
            break;
        }
        for (tag, pair) in dirty {
            let backing = Reader::new(&pair.base, deadline)?;
            let overlay = Reader::new(&pair.overlay, deadline)?;
            if snapshot_digest(&overlay, &backing, &pair.path, tag, mode)? != pair.digest {
                return Err(invalid());
            }
            // A write during this read must trigger another pass too.
            pair.overlay_meta = overlay.meta;
        }
    }
    Err(invalid())
}

fn stable_digest(
    overlay: &File,
    deadline: Instant,
    mut hash: impl FnMut(&Reader<'_>) -> DriverResult<Sha256Digest>,
) -> DriverResult<(Sha256Digest, Metadata)> {
    let mut reader = Reader::new(overlay, deadline)?;
    for _ in 0..MAX_PIN_PASSES {
        remaining_budget(deadline, Duration::MAX)?;
        let digest = hash(&reader)?;
        let next = Reader::new(overlay, deadline)?;
        let (before, after) = (&reader.meta, &next.meta);
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || after.len() < before.len()
            || after.modified()? < before.modified()?
        {
            return Err(invalid());
        }
        remaining_budget(deadline, Duration::MAX)?;
        // A matching digest cannot rule out a late write to a cluster
        // already read. Require one complete read with stable metadata.
        if before.len() == after.len() && before.modified()? == after.modified()? {
            return Ok((digest, next.meta));
        }
        reader = next;
    }
    Err(invalid())
}

fn snapshot_digest(
    r: &Reader<'_>,
    backing: &Reader<'_>,
    path: &Path,
    tag: &SafeSegment,
    mode: L1Digest,
) -> DriverResult<Sha256Digest> {
    let h = r.header(Some(path))?;
    let mut magic = [0; 4];
    backing.read(0, &mut magic)?;
    let format = h.backing.ok_or_else(invalid)?;
    if matches!(format, BackingFormat::Qcow2) {
        // API 35 can ship a standalone QCOW2 userdata-qemu.img. Permit
        // only this explicitly typed leaf, never a second backing edge.
        let leaf = backing.header(None)?;
        if path.file_name() != Some("userdata-qemu.img".as_ref())
            || leaf.count != 0
            || leaf.table != 0
            || leaf.size != h.size
        {
            return Err(invalid());
        }
    } else if &magic == b"QFI\xfb" {
        return Err(invalid());
    }

    let snapshot = r.find(&h, tag)?;
    let mut hash = Sha256::new();
    hash.update(h.version.to_be_bytes());
    hash.update(h.cluster.trailing_zeros().to_be_bytes());
    hash.update([match format {
        BackingFormat::Raw => 0,
        BackingFormat::Qcow2 => 1,
    }]);
    snapshot.hash(r, &h, &mut hash, mode)?;
    #[cfg(test)]
    super::quick_boot_tests::after_saved_read(tag, path);
    Ok(Sha256Digest::from_bytes(hash.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved_digest(pointer: u64, payload: u8) -> DriverResult<Sha256Digest> {
        let file = tempfile::NamedTempFile::new().unwrap();
        let file = file.as_file();
        file.set_len(5 * 512)?;
        file.write_all_at(&pointer.to_be_bytes(), 512)?;
        // Identical L2 tables isolate the L1 offset's contribution to the digest.
        for offset in [1024, 1536] {
            file.write_all_at(&2048u64.to_be_bytes(), offset)?;
        }
        file.write_all_at(&[payload], 2048)?;
        let reader = Reader::new(file, Instant::now() + Duration::from_secs(5))?;
        let header = Header {
            version: 3,
            cluster: 512,
            size: 512,
            backing: None,
            count: 1,
            table: 0,
        };
        let snapshot = Snapshot {
            l1: 512,
            entries: 1,
            size: 512,
            vm_size: 0,
        };
        let mut hash = Sha256::new();
        snapshot.hash(&reader, &header, &mut hash, L1Digest::Normalized)?;
        Ok(Sha256Digest::from_bytes(hash.finalize().into()))
    }

    #[test]
    fn l1_copied_hint_does_not_change_saved_digest() {
        assert_eq!(
            saved_digest(COPIED | 1024, 42).unwrap(),
            saved_digest(1024, 42).unwrap()
        );
    }

    #[test]
    fn l1_offsets_and_payload_remain_pinned() {
        let saved = saved_digest(1024, 42).unwrap();
        assert_ne!(saved, saved_digest(1536, 42).unwrap());
        assert_ne!(saved, saved_digest(1024, 43).unwrap());
        for invalid in [COPIED, COPIED | 1024 | (1 << 62), 1025] {
            assert!(saved_digest(invalid, 42).is_err());
        }
    }

    #[test]
    fn live_growth_requires_a_stable_read_even_when_digests_match() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let digest = Sha256Digest::of(b"saved");
        let (pinned, meta) = stable_digest(file.as_file(), deadline, |reader| {
            if reader.meta.len() == 0 {
                file.as_file().set_len(1)?;
            }
            Ok(digest)
        })
        .unwrap();
        assert_eq!(pinned, digest);
        assert_eq!(meta.len(), 1);

        let mut passes = 0;
        let unstable = stable_digest(file.as_file(), deadline, |reader| {
            passes += 1;
            file.as_file().set_len(reader.meta.len() + 1)?;
            Ok(digest)
        });
        assert_eq!(passes, MAX_PIN_PASSES);
        assert_eq!(
            unstable.unwrap_err().code,
            super::super::DriverErrorCode::CapabilityUnsupported
        );
    }

    #[test]
    fn new_hard_link_invalidates_even_matching_pins() {
        let dir = tempfile::tempdir().unwrap();
        let overlay = dir.path().join("overlay");
        let file = File::create(&overlay).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = stable_digest(&file, deadline, |reader| {
            if reader.meta.len() == 0 {
                file.set_len(1)?;
            } else {
                std::fs::hard_link(&overlay, dir.path().join("alias"))?;
            }
            Ok(Sha256Digest::of(b"saved"))
        });
        assert_eq!(
            result.unwrap_err().code,
            super::super::DriverErrorCode::CapabilityUnsupported
        );
    }

    #[test]
    fn backing_path_cannot_hide_an_external_link_behind_parent_steps() {
        let disk = Path::new("/home/avd/phone.avd/data.img");
        for path in ["data.img", "/home/avd/../avd/phone.avd//data.img"] {
            verify_backing(Path::new(path), disk).unwrap();
        }
        for path in [
            "/tmp/data.img",
            "dir/../data.img",
            "/home/avd/phone.avd/link/../data.img",
        ] {
            assert!(verify_backing(Path::new(path), disk).is_err());
        }
    }

    #[test]
    fn reject_overflow_and_expired_reads() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut buf = [0; 8];
        let reader = Reader::new(file.as_file(), Instant::now() + Duration::from_secs(1)).unwrap();
        assert!(reader.read(u64::MAX, &mut buf).is_err());
        let expired = Reader::new(file.as_file(), Instant::now()).unwrap();
        assert_eq!(
            expired.read(0, &mut buf).unwrap_err().code,
            super::super::DriverErrorCode::Timeout
        );
    }
}
