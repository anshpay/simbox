//! Finds processes of a phone that this driver cannot prove are its own.
//!
//! `discover_bound_pids` accepts only x86Sim's own program and its children. A
//! real phone also runs Darling loaders, a `darlingserver` and host helpers
//! that carry other marks and are often re-parented. Freezing only the known
//! ones would leave the phone half running, so their presence refuses the
//! freeze and blocks any "all stopped" report. Processes whose marks cannot be
//! read, and that share no x86Sim scope with one that can, stay invisible.

use super::identity::DEFAULT_PHONE;
use super::*;

/// More than Linux lets a program's arguments and environment hold.
const MAX_MARKS_BYTES: u64 = 8 * 1024 * 1024;
const MAX_DEVICE_BYTES: u64 = 64 * 1024;
const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;
const BOOTSTRAP: &str = "/data/var/run/launchd_bootstrap.plist";

struct Seen {
    task: BoundPid,
    marked: bool,
    scope: Option<String>,
}

impl X86SimDriver {
    /// The phone's processes, or an error when any of them is not provably its own.
    pub(super) fn whole_phone(&self, uuid: &str, device_dir: &Path) -> DriverResult<Vec<BoundPid>> {
        let (found, strays) = self.phone_processes(uuid, device_dir)?;
        if strays.is_empty() {
            return Ok(found);
        }
        Err(DriverError {
            hint: Some(
                "Freezing or stopping only part of a phone is unsafe. Use x86Sim itself to pause or stop it."
                    .into(),
            ),
            ..DriverError::new(
                DriverErrorCode::CapabilityUnsupported,
                format!(
                    "not supported yet for this x86Sim phone: {} of its processes cannot be verified (PIDs {strays:?})",
                    strays.len()
                ),
            )
        })
    }

    pub(super) fn no_phone_processes(&self, uuid: &str, device_dir: &Path) -> DriverResult<bool> {
        let (found, strays) = self.phone_processes(uuid, device_dir)?;
        Ok(found.is_empty() && strays.is_empty())
    }

    fn phone_processes(
        &self,
        uuid: &str,
        device_dir: &Path,
    ) -> DriverResult<(Vec<BoundPid>, Vec<u32>)> {
        // Look for marks first. A verified process that starts in between is
        // then in `found` and never mistaken for a stray.
        let seen = self.scan_marks(uuid, device_dir)?;
        let found = self.discover_bound_pids(uuid, device_dir)?;
        let is_found = |task: &BoundPid| found.binary_search(task).is_ok();
        let scopes: BTreeSet<&String> = seen
            .iter()
            .filter(|p| p.marked || is_found(&p.task))
            .filter_map(|p| p.scope.as_ref())
            .collect();
        let mut strays = Vec::new();
        for p in &seen {
            let ours = p.marked || p.scope.as_ref().is_some_and(|s| scopes.contains(s));
            if ours && !is_found(&p.task) && self.generation_alive(&p.task)? {
                strays.push(p.task.pid);
            }
        }
        Ok((found, strays))
    }

    fn scan_marks(&self, uuid: &str, device_dir: &Path) -> DriverResult<Vec<Seen>> {
        let marks = PhoneMarks::new(uuid, device_dir, self.scratch_dirs().as_deref())?;
        let proc_fd = cow::directory(&self.cfg.proc_root, false)?;
        let mut seen = Vec::new();
        for name in cow::names(&proc_fd)? {
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if pid <= 1 || (self.cfg.proc_root == Path::new("/proc") && pid == std::process::id()) {
                continue;
            }
            let Some(stat) = self.read_proc_stat(pid)? else {
                continue;
            };
            let Ok(dir) = cow::subdir(&proc_fd, &name) else {
                continue;
            };
            // Other users' processes hide their environment. Read what is readable.
            let read = |file| {
                read_anchored_file(&dir, OsStr::new(file), MAX_MARKS_BYTES).unwrap_or_default()
            };
            // As x86Sim does, resolve a relative folder where the process runs.
            let cwd = rfs::readlinkat(&dir, "cwd", Vec::new())
                .map(|link| PathBuf::from(OsStr::from_bytes(link.as_bytes())))
                .unwrap_or_default();
            seen.push(Seen {
                task: BoundPid {
                    pid,
                    starttime_ticks: stat.starttime_ticks,
                },
                marked: marks.on(&read("cmdline"), &read("environ"), &cwd)
                    || (read("comm").trim_ascii() == b"mldr"
                        && first_in_namespace(&read("status"))
                        && marks.mounted(&read("mountinfo"))),
                scope: x86sim_scope(&read("cgroup")),
            });
        }
        Ok(seen)
    }

    /// Where x86Sim keeps the phones' Darling prefixes. An AppImage puts them in
    /// its cache folder, and a checkout goes by its `config.sh`. `None` when a
    /// setting that only a shell can work out may decide it.
    fn scratch_dirs(&self) -> Option<Vec<PathBuf>> {
        let variable = |name: &str| {
            let value = self.cfg.env_overrides.get(name).map(OsString::from);
            value
                .or_else(|| env::var_os(name))
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        let home = |below: &str| variable("HOME").map(|home| home.join(below));
        let data = &self.cfg.x86sim_data_dir;
        let installed = data.join("app").is_dir() && data.join("cli").is_symlink();
        let mut dirs = Vec::new();
        if installed {
            let cache = variable("XDG_CACHE_HOME").or_else(|| home(".cache"))?;
            dirs.push(cache.join("x86sim"));
            dirs.extend(variable("X86SIM_CACHE"));
        }
        if let Some(dir) = variable("X86SIM_SCRATCH") {
            dirs.push(dir);
        } else {
            let settings = variable("X86SIM_CONFIG").unwrap_or_else(|| data.join("x86sim.env"));
            if !settings.is_absolute() || !leaves_scratch_alone(&settings).unwrap_or(false) {
                return None;
            }
            if !installed {
                dirs.push(home("scratch/x86sim")?);
            }
        }
        dirs.iter().all(|dir| dir.is_absolute()).then_some(dirs)
    }
}

/// Whether this settings file says nothing about the scratch folder.
fn leaves_scratch_alone(settings: &Path) -> io::Result<bool> {
    match std::fs::metadata(settings) {
        Ok(meta) if !meta.is_file() => return Ok(false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
        meta => meta?,
    };
    let mut bytes = Vec::new();
    File::open(settings)?
        .take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut bytes)?;
    let says = |line: &str| !line.trim_start().starts_with('#') && line.contains("X86SIM_SCRATCH");
    Ok(bytes.len() as u64 <= MAX_SETTINGS_BYTES
        && !String::from_utf8_lossy(&bytes).lines().any(says))
}

/// What x86Sim puts in the arguments or environment of a phone's processes.
struct PhoneMarks<'a> {
    uuid: &'a str,
    device_dir: &'a Path,
    places: Vec<Place>,
}

/// Where one boot of a phone keeps what is not in the phone's own folder.
struct Place {
    /// `a64prefix`, or `a64prefix-<slug>`: the folder name of its Darling prefix.
    prefix_name: String,
    /// The whole path of that prefix, as x86Sim writes it and as the kernel shows
    /// it. `None` when Simbox cannot tell, and the folder name has to do.
    prefixes: Option<Vec<PathBuf>>,
    /// `var/run-a64`, or `var/run-a64-<slug>`.
    state_dir: PathBuf,
    /// `x86sim-st-<hash of the state folder>`: where its host helpers listen.
    socket_dir: String,
}

impl Place {
    fn new(device_dir: &Path, slug: &str, scratch: Option<&[PathBuf]>) -> DriverResult<Self> {
        let state_dir =
            canonicalize_or_lexical(&device_dir.with_file_name(format!("run-a64{slug}")))?;
        // The same FNV-1a hash as x86Sim's `rundir::sockets`.
        let hash = state_dir
            .as_os_str()
            .as_bytes()
            .iter()
            .fold(0x811c_9dc5_u32, |h, b| {
                (h ^ u32::from(*b)).wrapping_mul(0x0100_0193)
            });
        let prefix_name = format!("a64prefix{slug}");
        let prefixes = scratch.map(|dirs| {
            let written = dirs.iter().map(|dir| dir.join(&prefix_name));
            written
                .flat_map(|path| [canonicalize_or_lexical(&path).ok(), Some(path)])
                .flatten()
                .collect()
        });
        Ok(Self {
            prefix_name,
            prefixes,
            state_dir,
            socket_dir: format!("x86sim-st-{hash:08x}"),
        })
    }

    /// Whether a mount at this path is the prefix itself.
    fn is_prefix(&self, path: &Path) -> bool {
        match &self.prefixes {
            Some(prefixes) => prefixes.iter().any(|prefix| path == prefix),
            None => path.file_name() == Some(OsStr::new(&self.prefix_name)),
        }
    }

    /// Whether this path is the prefix or something inside it.
    fn has_in_prefix(&self, path: &Path) -> bool {
        match &self.prefixes {
            Some(prefixes) => path
                .ancestors()
                .any(|dir| prefixes.iter().any(|prefix| same_dir(dir, prefix))),
            None => path
                .components()
                .any(|part| part.as_os_str() == self.prefix_name.as_str()),
        }
    }

    /// Whether the last boot that used this place was of this phone.
    fn runs(&self, device_dir: &Path) -> bool {
        cow::directory(&self.state_dir, false)
            .and_then(|dir| read_anchored_file(&dir, OsStr::new("device"), MAX_DEVICE_BYTES))
            .is_ok_and(|bytes| {
                same_dir(Path::new(OsStr::from_bytes(bytes.trim_ascii())), device_dir)
            })
    }
}

impl<'a> PhoneMarks<'a> {
    fn new(uuid: &'a str, device_dir: &'a Path, scratch: Option<&[PathBuf]>) -> DriverResult<Self> {
        let slug = device_dir
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|leaf| leaf.strip_prefix(DEFAULT_PHONE))
            .unwrap_or_default();
        let mut places = vec![Place::new(device_dir, slug, scratch)?];
        if !slug.is_empty() {
            // A phone started by hand can use the default phone's places.
            let default = Place::new(device_dir, "", scratch)?;
            if default.runs(device_dir) {
                places.push(default);
            }
        }
        Ok(Self {
            uuid,
            device_dir,
            places,
        })
    }

    fn on(&self, cmdline: &[u8], environ: &[u8], cwd: &Path) -> bool {
        self.in_arguments(cmdline, cwd)
            || environ
                .split(|b| *b == 0)
                .any(|entry| self.in_entry(entry, cwd))
    }

    fn in_arguments(&self, cmdline: &[u8], cwd: &Path) -> bool {
        let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
        let program = args
            .first()
            .and_then(|arg| Path::new(OsStr::from_bytes(arg)).file_name());
        if program == Some(OsStr::new("darlingserver"))
            && args.get(1).is_some_and(|arg| self.in_prefix(arg, cwd))
        {
            return true;
        }
        // x86Sim's host helpers: `x86sim-ctl ctl <helper> <socket>`.
        if args.get(1) == Some(&&b"ctl"[..])
            && args.iter().skip(3).any(|arg| {
                Path::new(OsStr::from_bytes(arg))
                    .parent()
                    .is_some_and(|dir| {
                        self.places.iter().any(|place| {
                            dir.file_name() == Some(OsStr::new(&place.socket_dir))
                                || same_dir(&cwd.join(dir), &place.state_dir)
                        })
                    })
            })
        {
            return true;
        }
        // The phone's first process names its folder as Darling sees it.
        args.iter()
            .filter_map(|arg| std::str::from_utf8(arg).ok())
            .filter_map(|arg| {
                arg.split_once("/Volumes/SystemRoot")?
                    .1
                    .split_once(BOOTSTRAP)
            })
            .any(|(dir, _)| same_dir(Path::new(dir), self.device_dir))
    }

    fn in_entry(&self, entry: &[u8], cwd: &Path) -> bool {
        let Some(split) = entry.iter().position(|b| *b == b'=') else {
            return false;
        };
        let value = &entry[split + 1..];
        let path = cwd.join(OsStr::from_bytes(value));
        match &entry[..split] {
            b"SIMULATOR_UDID" | b"X86SIM_DEVICE_UUID" => {
                value.eq_ignore_ascii_case(self.uuid.as_bytes())
            }
            b"X86SIM_DEVICE" => !value.is_empty() && names_phone(value, &path, self.device_dir),
            b"A64_DEVICE" | b"X86SIM_DEVICE_DIR" => same_dir(&path, self.device_dir),
            b"A64_STATE" | b"X86SIM_STATE" => self
                .places
                .iter()
                .any(|place| same_dir(&path, &place.state_dir)),
            b"DPREFIX" | b"A64_DPREFIX" | b"__mldr_sockpath" => self.in_prefix(value, cwd),
            _ => false,
        }
    }

    /// Whether a phone's prefix is among these mounts.
    fn mounted(&self, mountinfo: &[u8]) -> bool {
        mountinfo.split(|b| *b == b'\n').any(|line| {
            line.split(|b| *b == b' ')
                .nth(4)
                .map(unescape_mount)
                .is_some_and(|path| self.places.iter().any(|place| place.is_prefix(&path)))
        })
    }

    fn in_prefix(&self, value: &[u8], cwd: &Path) -> bool {
        let path = cwd.join(OsStr::from_bytes(value));
        self.places.iter().any(|place| place.has_in_prefix(&path))
    }
}

/// The kernel writes a space, tab, line break or backslash as `\` and three octal digits.
fn unescape_mount(field: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&byte, after)) = rest.split_first() {
        let (byte, after) = match after {
            [
                a @ b'0'..=b'3',
                b @ b'0'..=b'7',
                c @ b'0'..=b'7',
                after @ ..,
            ] if byte == b'\\' => ((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'), after),
            _ => (byte, after),
        };
        out.push(byte);
        rest = after;
    }
    PathBuf::from(OsStr::from_bytes(&out))
}

/// Whether this is process 1 of its own namespace. With the name `mldr` and the
/// phone's prefix mounted, that is how x86Sim finds what is left of a boot: such
/// a process can have no arguments or environment to go by.
fn first_in_namespace(status: &[u8]) -> bool {
    String::from_utf8_lossy(status)
        .lines()
        .find_map(|line| line.strip_prefix("NSpid:"))
        .is_some_and(|pids| pids.split_whitespace().next_back() == Some("1"))
}

/// `expected` is already canonical. A path that is still relative names nothing.
pub(super) fn same_dir(path: &Path, expected: &Path) -> bool {
    path.is_absolute() && canonicalize_or_lexical(path).is_ok_and(|dir| dir == expected)
}

/// The systemd scope x86Sim gives each boot, `x86sim-<pid>.scope`.
fn x86sim_scope(cgroup: &[u8]) -> Option<String> {
    String::from_utf8_lossy(cgroup)
        .split(['/', '\n'])
        .find(|part| part.starts_with("x86sim-") && part.ends_with(".scope"))
        .map(str::to_owned)
}
