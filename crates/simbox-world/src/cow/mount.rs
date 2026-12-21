//! Device numbers cannot distinguish same-device bind mounts. Both statx
//! and procfs fdinfo report the Linux mount ID for a pinned descriptor.
use super::{AtFlags, File, Mode, OFlags, OsStr, READ, Read, check_identity, fs, invalid, io};
use rustix::io::Errno;
use std::{
    ffi::OsString,
    os::{fd::AsRawFd, unix::ffi::OsStringExt},
    path::{Path, PathBuf},
};

pub(crate) fn mount_id(dir: &File, name: &OsStr) -> io::Result<u64> {
    let flag = fs::StatxFlags::MNT_ID;
    let result = fs::statx(
        dir,
        name,
        AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        flag,
    );
    #[cfg(test)]
    let result = tests::statx_result(result);
    match result {
        Ok(info) if info.stx_mask & flag.bits() != 0 => return Ok(info.stx_mnt_id),
        Ok(_)
        | Err(Errno::NOSYS | Errno::PERM | Errno::ACCESS | Errno::INVAL | Errno::OPNOTSUPP) => (),
        Err(e) => return Err(e.into()),
    }

    if name.is_empty() {
        return fd_mount_id(dir);
    }
    // O_PATH pins even unreadable entries and symlinks without opening
    // file contents or releasing process-owned SQLite locks on close.
    let before = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let pinned = File::from(fs::openat(dir, name, flags, Mode::empty())?);
    check_identity(&pinned, &before)?;
    fd_mount_id(&pinned)
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux mount ID unavailable from statx and procfs",
    )
}

fn fd_mount_id(file: &File) -> io::Result<u64> {
    // After unshare(CLONE_FILES), /proc/self can describe a different
    // file in the thread-group leader's table. Never fall back to it.
    let path = format!("/proc/thread-self/fdinfo/{}", file.as_raw_fd());
    let opened = fs::open(path, READ, Mode::empty());
    #[cfg(test)]
    let opened = if tests::NO_FDINFO.get() {
        Err(Errno::NOENT)
    } else {
        opened
    };
    let info = match opened {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT | Errno::ACCESS | Errno::PERM) => return Err(unavailable()),
        Err(e) => return Err(e.into()),
    };
    if fs::fstatfs(&info)?.f_type != fs::PROC_SUPER_MAGIC {
        return Err(invalid("expected procfs for descriptor mount ID"));
    }
    let mut text = String::new();
    info.take(4097).read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(invalid("oversized descriptor info"));
    }
    parse_mount_id(&text)
}

fn parse_mount_id(text: &str) -> io::Result<u64> {
    let mut ids = text.lines().filter_map(|line| line.strip_prefix("mnt_id:"));
    let value = ids.next().ok_or_else(unavailable)?.trim();
    if ids.next().is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("invalid descriptor mount ID"));
    }
    value
        .parse()
        .map_err(|_| invalid("invalid descriptor mount ID"))
}

const MAX_MOUNTINFO_BYTES: u64 = 4 * 1024 * 1024;

fn unescape_mountinfo(raw: &str) -> PathBuf {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let (Some(a), Some(b), Some(c)) = (
                bytes[i + 1].checked_sub(b'0').filter(|&d| d < 8),
                bytes[i + 2].checked_sub(b'0').filter(|&d| d < 8),
                bytes[i + 3].checked_sub(b'0').filter(|&d| d < 8),
            )
        {
            out.push((a << 6) | (b << 3) | c);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    PathBuf::from(OsString::from_vec(out))
}

fn parse_mountinfo_line(line: &str) -> io::Result<(u64, &str, PathBuf, PathBuf)> {
    let mut fields = line.split(' ');
    let mnt_id = fields
        .next()
        .ok_or_else(|| invalid("malformed mountinfo line"))?
        .parse::<u64>()
        .map_err(|_| invalid("invalid mountinfo mount ID"))?;
    let _parent_id = fields
        .next()
        .ok_or_else(|| invalid("malformed mountinfo line"))?;
    let maj_min = fields
        .next()
        .ok_or_else(|| invalid("malformed mountinfo line"))?;
    let root = fields
        .next()
        .ok_or_else(|| invalid("malformed mountinfo line"))?;
    let mount_point = fields
        .next()
        .ok_or_else(|| invalid("malformed mountinfo line"))?;
    Ok((
        mnt_id,
        maj_min,
        unescape_mountinfo(root),
        unescape_mountinfo(mount_point),
    ))
}

fn check_mountinfo_text(text: &str, base_mnt_id: u64, dir_path: &Path) -> io::Result<()> {
    let mut entries = Vec::new();
    let mut base_source: Option<(&str, PathBuf)> = None;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (mnt_id, maj_min, root, mount_point) = parse_mountinfo_line(line)?;
        if mnt_id == base_mnt_id {
            if let Ok(rel) = dir_path.strip_prefix(&mount_point) {
                let fs_root = if rel.as_os_str().is_empty() {
                    root
                } else {
                    root.join(rel)
                };
                base_source = Some((maj_min, fs_root));
            }
            continue;
        }
        entries.push((maj_min, root, mount_point));
    }
    for (maj_min, root, mount_point) in entries {
        if mount_point.starts_with(dir_path) {
            return Err(invalid("mounted store entry"));
        }
        if let Some((base_dev, ref dir_fs_root)) = base_source
            && maj_min == base_dev
            && root.starts_with(dir_fs_root)
        {
            return Err(invalid("mounted store entry"));
        }
    }
    Ok(())
}

/// Reject any bind mount located inside `dir_path` (or bind-mounting a subtree
/// of `dir_path` elsewhere) without walking live mutable directory contents.
pub(crate) fn check_no_submounts(dir: &File, dir_path: &Path) -> io::Result<()> {
    let base_mnt_id = mount_id(dir, OsStr::new(""))?;
    let file = match fs::open("/proc/thread-self/mountinfo", READ, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT | Errno::ACCESS | Errno::PERM) => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Linux mountinfo unavailable",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    if fs::fstatfs(&file)?.f_type != fs::PROC_SUPER_MAGIC {
        return Err(invalid("expected procfs for mountinfo"));
    }
    let mut text = String::new();
    file.take(MAX_MOUNTINFO_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_MOUNTINFO_BYTES {
        return Err(invalid("oversized mountinfo"));
    }
    check_mountinfo_text(&text, base_mnt_id, dir_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cow::{Stage, clone_file_cow, mkdir, names};
    use std::{cell::Cell, os::unix::fs::symlink};

    // Restrict simulated host capabilities to this test thread, including
    // calls made by Stage::drop.
    thread_local! {
        static STATX_ERROR: Cell<Option<Errno>> = const { Cell::new(None) };
        static MASK_MISSING: Cell<bool> = const { Cell::new(false) };
        pub(super) static NO_FDINFO: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn statx_result(
        result: rustix::io::Result<fs::Statx>,
    ) -> rustix::io::Result<fs::Statx> {
        if let Some(error) = STATX_ERROR.get() {
            return Err(error);
        }
        result.map(|mut info| {
            if MASK_MISSING.get() {
                info.stx_mask &= !fs::StatxFlags::MNT_ID.bits();
            }
            info
        })
    }

    #[test]
    fn fdinfo_uses_the_calling_threads_unshared_descriptor_table() -> io::Result<()> {
        use nix::sched::{CloneFlags, unshare};

        let slot = File::open("/")?;
        let proc = File::open("/proc")?;
        let root_id = fd_mount_id(&slot)?;
        let proc_id = fd_mount_id(&proc)?;
        assert_ne!(root_id, proc_id);

        let worker_id = std::thread::scope(|scope| {
            scope
                .spawn(|| -> io::Result<u64> {
                    unshare(CloneFlags::CLONE_FILES)?;
                    // Only the worker's copy of this descriptor now points at procfs.
                    nix::unistd::dup2(proc.as_raw_fd(), slot.as_raw_fd())?;
                    STATX_ERROR.set(Some(Errno::NOSYS));
                    mount_id(&slot, "".as_ref())
                })
                .join()
                .map_err(|_| io::Error::other("fdinfo worker panicked"))
        })??;
        assert_eq!(worker_id, proc_id);
        assert_eq!(fd_mount_id(&slot)?, root_id);
        Ok(())
    }

    #[test]
    fn fdinfo_handles_named_and_pinned_entries_without_following_links() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let parent = File::open(tmp.path())?;
        let expected = mount_id(&parent, "".as_ref())?;
        symlink("missing", tmp.path().join("link"))?;
        MASK_MISSING.set(true);
        assert_eq!(mount_id(&parent, "link".as_ref())?, expected);
        assert_eq!(mount_id(&parent, "".as_ref())?, expected);
        assert_eq!(
            mount_id(&parent, "missing".as_ref()).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        MASK_MISSING.set(false);
        Ok(())
    }

    #[test]
    fn blocked_statx_cleans_standalone_and_store_stages() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let parent = File::open(tmp.path())?;
        let src = tmp.path().join("source");
        let dst = tmp.path().join("copy");
        std::fs::write(&src, b"data")?;
        for error in [Errno::NOSYS, Errno::PERM] {
            STATX_ERROR.set(Some(error));
            clone_file_cow(&src, &dst)?;
            assert_eq!(std::fs::read(&dst)?, b"data");
            assert_eq!(
                clone_file_cow(&src, &dst).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            std::fs::remove_file(&dst)?;
            let (_guard, stage) = Stage::for_store(&parent)?;
            mkdir(&stage.dir, "nested".as_ref())?;
            drop(stage);
            assert_eq!(names(&parent)?, ["source"]);
        }
        STATX_ERROR.set(None);
        Ok(())
    }

    #[test]
    fn missing_mount_ids_refuse_scratch_before_creation() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let parent = File::open(tmp.path())?;
        STATX_ERROR.set(Some(Errno::PERM));
        NO_FDINFO.set(true);
        for result in [Stage::new(&parent), Stage::claimed(&parent)] {
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::Unsupported));
            assert!(names(&parent)?.is_empty());
        }
        NO_FDINFO.set(false);
        drop(Stage::new(&parent)?);
        STATX_ERROR.set(None);
        assert!(names(&parent)?.is_empty());
        Ok(())
    }

    #[test]
    fn fdinfo_requires_one_unambiguous_decimal_mount_id() -> io::Result<()> {
        assert_eq!(parse_mount_id("pos:\t0\nmnt_id:\t42\nino:\t10\n")?, 42);
        for text in [
            "ino: 42",
            "mnt_id:",
            "mnt_id: +1",
            "mnt_id: 3x",
            "mnt_id: 3\nmnt_id: 4",
            "mnt_id: 18446744073709551616",
        ] {
            assert!(parse_mount_id(text).is_err());
        }
        Ok(())
    }

    #[test]
    fn mountinfo_detects_submounts_and_exported_bind_mounts() -> io::Result<()> {
        let clean = "10 1 0:30 /@home /home rw - btrfs /dev/root rw\n\
                     11 10 0:30 /@home/other /home/user/forks2 rw - btrfs /dev/root rw\n";
        check_mountinfo_text(clean, 10, Path::new("/home/user/forks"))?;

        let inside = "10 1 0:30 /@home /home rw - btrfs /dev/root rw\n\
                      12 10 0:30 /@home/out /home/user/forks/work/a\\040b rw - btrfs /dev/root rw\n";
        assert_eq!(
            check_mountinfo_text(inside, 10, Path::new("/home/user/forks"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let exported = "10 1 0:30 /@home /home rw - btrfs /dev/root rw\n\
                        13 10 0:30 /@home/user/forks/work/f /home/user/p1/f rw - btrfs /dev/root rw\n";
        assert_eq!(
            check_mountinfo_text(exported, 10, Path::new("/home/user/forks"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let at_root = "20 1 0:31 / /mnt/forks rw - tmpfs tmpfs rw\n\
                       21 20 0:31 /work/f /tmp/p1/f rw - tmpfs tmpfs rw\n";
        assert_eq!(
            check_mountinfo_text(at_root, 20, Path::new("/mnt/forks"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        Ok(())
    }
}
