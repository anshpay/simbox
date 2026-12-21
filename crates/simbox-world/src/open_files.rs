//! A close of *any* descriptor can release POSIX record locks on that inode
//! held by SQLite elsewhere in this process. Check before opening source files.
//! The caller must still exclude concurrent opens and mutations during capture.
use std::{collections::HashSet, fs, io};

use nix::sys::stat::fstat;

#[cfg(target_os = "linux")]
pub(crate) fn proc_fds() -> io::Result<fs::File> {
    use rustix::fs::{Mode, OFlags, open};

    // After unshare(CLONE_FILES), only the caller's table matches both
    // fstat and the pinned descriptor used by recovery's chmodat.
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = fs::File::from(open("/proc/thread-self/fd", flags, Mode::empty())?);
    if rustix::fs::fstatfs(&dir)?.f_type != rustix::fs::PROC_SUPER_MAGIC {
        return Err(io::Error::other("expected procfs for descriptor listing"));
    }
    Ok(dir)
}

#[derive(Default)]
pub(crate) struct OpenFiles(HashSet<(nix::libc::dev_t, nix::libc::ino_t)>);

impl OpenFiles {
    pub fn current() -> io::Result<Self> {
        // A lowered RLIMIT_NOFILE does not close higher descriptors. Without
        // a complete OS listing we cannot safely open and close any source.
        // On Linux /dev/fd may just be an empty directory without procfs.
        #[cfg(target_os = "linux")]
        let listing = proc_fds();
        #[cfg(not(target_os = "linux"))]
        let listing = fs::File::open("/dev/fd");
        Self::from_listing(listing)
    }

    fn from_listing(listing: io::Result<fs::File>) -> io::Result<Self> {
        let mut files = Self::default();
        for entry in rustix::fs::Dir::new(listing?)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy();
            if matches!(name.as_ref(), "." | "..") {
                continue;
            }
            let fd = name
                .parse()
                .map_err(|_| io::Error::other("invalid file descriptor listing"))?;
            // fstat takes a descriptor number without taking ownership. Another
            // thread may close its own descriptor between enumeration and fstat.
            match fstat(fd) {
                Ok(stat) => {
                    files.0.insert((stat.st_dev, stat.st_ino));
                }
                Err(nix::errno::Errno::EBADF) => (),
                Err(e) => return Err(e.into()),
            }
        }
        // A real listing includes at least the directory descriptor itself.
        if files.0.is_empty() {
            return Err(io::Error::other("empty file descriptor listing"));
        }
        Ok(files)
    }

    pub fn check(&self, stat: &rustix::fs::Stat) -> io::Result<()> {
        if self.0.contains(&(stat.st_dev as _, stat.st_ino as _)) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "source already open in this process, close it before capture or snapshot from a separate process",
            ));
        }
        Ok(())
    }
}

#[test]
fn current_listing_protects_a_live_file_and_releases_it_after_close() {
    let tmp = tempfile::tempdir().unwrap();
    let held = fs::File::create(tmp.path().join("source")).unwrap();
    let stat = rustix::fs::fstat(&held).unwrap();
    assert_eq!(
        OpenFiles::current()
            .unwrap()
            .check(&stat)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ResourceBusy
    );
    drop(held);
    OpenFiles::current().unwrap().check(&stat).unwrap();
}

#[test]
fn incomplete_listing_cannot_authorize_capture() {
    assert!(OpenFiles::from_listing(Err(io::ErrorKind::PermissionDenied.into())).is_err());
    let tmp = tempfile::tempdir().unwrap();
    assert!(OpenFiles::from_listing(fs::File::open(tmp.path())).is_err());
    fs::write(tmp.path().join("unknown"), b"").unwrap();
    assert!(OpenFiles::from_listing(fs::File::open(tmp.path())).is_err());
}
