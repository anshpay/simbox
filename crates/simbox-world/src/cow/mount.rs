//! Device numbers cannot distinguish same-device bind mounts. Both statx
//! and procfs fdinfo report the Linux mount ID for a pinned descriptor.
use super::{AtFlags, File, Mode, OFlags, OsStr, READ, Read, check_identity, fs, invalid, io};
use rustix::io::Errno;
use std::os::fd::AsRawFd;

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
}
