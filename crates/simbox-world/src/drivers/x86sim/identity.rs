//! Which phone is which, as x86Sim itself lays them out.
//!
//! x86Sim keeps each phone in `<data>/var/device-a64` or
//! `<data>/var/device-a64-<slug>`. `x86sim device list --json` gives that
//! folder but no UUID. The UUID is the `SIMULATOR_UDID` line of the folder's
//! `sim.env`. Written from x86Sim's public v0.18.0 source and never run against
//! a real phone.

use super::*;

pub(super) const DEFAULT_PHONE: &str = "device-a64";
const MAX_SIM_ENV_BYTES: u64 = 64 * 1024;
const MAX_NAME_BYTES: u64 = 64 * 1024;
const MAX_PAIRS_BYTES: u64 = 1024 * 1024;
const UUID_FIELDS: [&str; 5] = ["uuid", "udid", "device_uuid", "id", "device_id"];

pub(super) struct InventoryRow {
    /// The display name when Simbox can use it, otherwise the folder name.
    pub(super) name: SafeSegment,
    /// Every UUID the row or its `sim.env` claims, so a broken row still counts
    /// as a duplicate.
    pub(super) uuid_claims: BTreeSet<String>,
    pub(super) device_dir: PathBuf,
    pub(super) state: String,
    /// x86Sim's own pause. It freezes its `x86sim-<pid>.scope`, which Simbox
    /// never does, so this is never a pause made by Simbox.
    pub(super) paused: bool,
    pub(super) runtime: Option<String>,
    /// Why this row must not be used, if anything about it did not check out.
    fault: Option<String>,
}

impl InventoryRow {
    pub(super) fn uuid(&self) -> DriverResult<&String> {
        if self.uuid_claims.len() > 1 {
            return Err(DriverError::new(
                DriverErrorCode::IdentityAmbiguous,
                format!("x86sim device '{}' reports conflicting UUIDs", self.name),
            ));
        }
        let refuse = |why: &str| {
            DriverError::new(
                DriverErrorCode::IdentityMismatch,
                format!("cannot identify x86sim device '{}': {why}", self.name),
            )
        };
        if let Some(why) = &self.fault {
            return Err(refuse(why));
        }
        self.uuid_claims
            .first()
            .ok_or_else(|| refuse("it has no UUID"))
    }
}

pub(super) fn uuid_counts(rows: &[InventoryRow]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for claim in rows.iter().flat_map(|row| &row.uuid_claims) {
        *counts.entry(claim.as_str()).or_default() += 1;
    }
    counts
}

/// The canonical folder of one phone. It must be a real folder directly under
/// `var/` with a phone's name. A folder that no longer exists is accepted, so
/// that a deleted phone can still be reconciled.
pub(super) fn phone_dir(devices_root: &Path, candidate: &Path) -> DriverResult<PathBuf> {
    validate_no_nul_or_parent(candidate, "device_dir")?;
    validate_no_nul_or_parent(devices_root, "x86sim_data_dir")?;
    if !candidate.is_absolute() {
        return Err(DriverError::new(
            DriverErrorCode::IdentityMismatch,
            "device_dir must be an absolute path",
        ));
    }
    let leaf = candidate
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|name| is_phone_folder(name));
    let canonical = canonicalize_or_lexical(candidate)?;
    match leaf {
        Some(leaf) if canonical == canonicalize_or_lexical(devices_root)?.join(leaf) => {
            reject_symlink_component(devices_root, leaf)?;
            Ok(canonical)
        }
        _ => Err(DriverError {
            hint: Some(
                "device_dir must be <x86sim_data_dir>/var/device-a64 or device-a64-<name>.".into(),
            ),
            ..DriverError::new(
                DriverErrorCode::IdentityMismatch,
                format!(
                    "device_dir '{}' is not an x86sim phone folder under '{}'",
                    candidate.display(),
                    devices_root.display()
                ),
            )
        }),
    }
}

fn is_phone_folder(name: &str) -> bool {
    name.strip_prefix(DEFAULT_PHONE)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
        && SafeSegment::new(name).is_ok()
}

/// The phone that x86Sim takes `name` to mean: the folder of that name, else the
/// phone with that display name, else the one whose folder ends with it. `None`
/// when that is no phone, more than one, or cannot be told.
pub(super) fn named_phone(var: &Path, name: &str) -> Option<PathBuf> {
    let key = name.trim();
    let is_phone = |dir: &Path| dir.join("sim.env").exists();
    if key.starts_with(DEFAULT_PHONE) && is_phone(&var.join(key)) {
        return Some(var.join(key));
    }
    let (mut names, mut endings) = (Vec::new(), Vec::new());
    for leaf in cow::names(&cow::directory(var, false).ok()?).ok()? {
        let dir = var.join(&leaf);
        let leaf = leaf.to_string_lossy();
        let Some(ending) = leaf.strip_prefix(DEFAULT_PHONE).filter(|_| is_phone(&dir)) else {
            continue;
        };
        if display_name(&dir, ending)?.eq_ignore_ascii_case(key) {
            names.push(dir);
        } else if ending
            .strip_prefix('-')
            .is_some_and(|slug| slug.eq_ignore_ascii_case(key))
        {
            endings.push(dir);
        }
    }
    match (names.as_slice(), endings.as_slice()) {
        ([dir], _) | ([], [dir]) => Some(dir.clone()),
        _ => None,
    }
}

/// The phone's `name` file, else a name made from the end of its folder's name.
/// `None` when the file is there and cannot be read.
fn display_name(dir: &Path, ending: &str) -> Option<String> {
    let file =
        File::open(dir).and_then(|dir| read_anchored_file(&dir, "name".as_ref(), MAX_NAME_BYTES));
    match file {
        Ok(bytes) => {
            let name = std::str::from_utf8(&bytes).unwrap_or_default().trim();
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let words = ending.trim_start_matches('-').replace(['-', '_'], " ");
    let words = words.trim();
    Some(match words.chars().next() {
        None => "Main device".into(),
        Some(_) if words.len() <= 2 => format!("Device {words}"),
        // The comparison ignores upper and lower case.
        Some(_) => words.into(),
    })
}

/// Opens a phone's folder without following a link at `var/` or below.
pub(super) fn open_phone_dir(devices_root: &Path, device_dir: &Path) -> io::Result<File> {
    let leaf = device_dir
        .file_name()
        .ok_or_else(|| invalid_io("device_dir has no folder name"))?;
    cow::subdir(&cow::directory(devices_root, false)?, leaf)
}

/// Every UUID `sim.env` declares. Having none, or one that is not a UUID, is a
/// fault, reported next to the claims that could be read.
fn sim_env_uuids(devices_root: &Path, device_dir: &Path) -> (BTreeSet<String>, Option<String>) {
    let bytes = match open_phone_dir(devices_root, device_dir)
        .and_then(|dir| read_anchored_file(&dir, OsStr::new("sim.env"), MAX_SIM_ENV_BYTES))
    {
        Ok(bytes) => bytes,
        Err(err) => return (BTreeSet::new(), Some(format!("cannot read sim.env: {err}"))),
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return (
            BTreeSet::new(),
            Some("sim.env is not valid text".to_owned()),
        );
    };
    let mut claims = BTreeSet::new();
    let mut fault = None;
    // x86Sim writes and reads plain `KEY=value` lines, with no quotes, `export`
    // or spaces around the value.
    for line in text.lines() {
        let Some(value) = line.strip_prefix("SIMULATOR_UDID=") else {
            continue;
        };
        match parse_canonical_uuid(value).filter(|_| value.trim() == value) {
            Some(uuid) => {
                claims.insert(uuid);
            }
            None => fault = Some("sim.env has a SIMULATOR_UDID that is not a UUID".to_owned()),
        }
    }
    if claims.is_empty() && fault.is_none() {
        fault = Some("sim.env has no SIMULATOR_UDID".to_owned());
    }
    (claims, fault)
}

/// Why x86Sim could take this folder for another phone. It lists every entry of
/// `var/` that starts with `device-a64`, links included. Given a folder, it uses
/// the first entry that leads there, and that entry's name decides which boot it
/// stops and what else it deletes.
fn linked_by(devices_root: &Path, device_dir: &Path) -> Option<String> {
    let find = || -> io::Result<Option<String>> {
        let id = |path: &Path| std::fs::metadata(path).map(|meta| (meta.dev(), meta.ino()));
        let own = id(device_dir)?;
        let other = cow::names(&cow::directory(devices_root, false)?)?
            .into_iter()
            .filter(|name| name.as_bytes().starts_with(DEFAULT_PHONE.as_bytes()))
            .filter(|name| device_dir.file_name() != Some(name.as_os_str()))
            // A link that leads nowhere is no phone to x86Sim either.
            .find(|name| id(&devices_root.join(name)).is_ok_and(|id| id == own));
        Ok(other.map(|name| format!("'{}' in var/ is the same folder", name.display())))
    };
    find().unwrap_or_else(|err| Some(format!("cannot check var/ for links: {err}")))
}

/// Reads the folder again and confirms that it still belongs to this UUID.
pub(super) fn confirm_phone(
    devices_root: &Path,
    device_dir: &Path,
    uuid: &str,
) -> DriverResult<()> {
    let dir = phone_dir(devices_root, device_dir)?;
    let (claims, fault) = sim_env_uuids(devices_root, &dir);
    let fault = fault.or_else(|| linked_by(devices_root, &dir));
    if fault.is_none() && claims.iter().eq([uuid]) {
        return Ok(());
    }
    Err(DriverError::new(
        DriverErrorCode::IdentityMismatch,
        format!(
            "'{}' no longer belongs to simulator UUID {uuid}{}",
            device_dir.display(),
            fault.map(|why| format!(": {why}")).unwrap_or_default()
        ),
    ))
}

/// Whether nothing is left at the phone's folder path. x86Sim stops listing a
/// phone whose `sim.env` is gone, even when all its data is still there.
pub(super) fn phone_dir_gone(device_dir: &Path) -> bool {
    std::fs::symlink_metadata(device_dir).is_err_and(|err| err.kind() == io::ErrorKind::NotFound)
}

/// Refuses a change to a paired phone or watch that would also change its
/// partner. Pairs are in `var/device_pairs.json`. x86Sim starts and stops both
/// halves of an active pair unless it says `"together": false`. Deleting one
/// half always unpairs and changes the other, whatever the pair says.
pub(super) fn refuse_paired_phone(
    devices_root: &Path,
    uuid: &str,
    deleting: bool,
) -> DriverResult<()> {
    let refuse = |message: &str, hint: &str| {
        Err(DriverError {
            hint: Some(hint.to_owned()),
            ..DriverError::new(DriverErrorCode::CapabilityUnsupported, message)
        })
    };
    let bytes = match cow::directory(devices_root, false)
        .and_then(|dir| read_anchored_file(&dir, OsStr::new("device_pairs.json"), MAX_PAIRS_BYTES))
    {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let doc = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default();
    let Some(pairs) = doc.get("pairs").and_then(serde_json::Value::as_object) else {
        return refuse(
            "cannot tell whether this x86Sim phone is paired with another device",
            "x86Sim's var/device_pairs.json is damaged. Repair it, then try again.",
        );
    };
    let member = |pair: &serde_json::Value, key: &str| {
        pair.get(key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|id| id.eq_ignore_ascii_case(uuid))
    };
    let off = |pair: &serde_json::Value, key: &str| {
        pair.get(key) == Some(&serde_json::Value::Bool(false))
    };
    let mut own = pairs
        .values()
        .filter(|pair| member(pair, "companion") || member(pair, "gizmo"));
    if deleting && own.next().is_some() {
        return refuse(
            "not supported yet: deleting this device would also change its paired phone or watch",
            "Unpair them in x86Sim, then try again.",
        );
    }
    // A pair is inactive unless it says so, but runs together unless it says not to.
    if own
        .any(|pair| pair.get("active").is_some() && !off(pair, "active") && !off(pair, "together"))
    {
        return refuse(
            "not supported yet: x86Sim starts and stops this device together with its paired phone or watch",
            "Unpair them in x86Sim, or turn off running together, then try again.",
        );
    }
    Ok(())
}

pub(super) fn parse_inventory_json(
    raw: &str,
    devices_root: &Path,
) -> DriverResult<Vec<InventoryRow>> {
    let failed = |message: &str| DriverError::new(DriverErrorCode::CommandFailed, message);
    let doc: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| failed("failed to parse x86sim device list JSON"))?;
    let obj = doc
        .as_object()
        .ok_or_else(|| failed("x86sim device list JSON root must be an object"))?;
    if obj.get("schema").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err(failed("unsupported x86sim device list JSON schema"));
    }
    obj.get("phones")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| failed("x86sim device list JSON missing 'phones' array"))?
        .iter()
        .map(|row| parse_row(row, devices_root))
        .collect()
}

fn parse_row(row: &serde_json::Value, devices_root: &Path) -> DriverResult<InventoryRow> {
    let field = |key: &str| {
        row.get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let mut uuid_claims: BTreeSet<String> = UUID_FIELDS
        .into_iter()
        .filter_map(|key| parse_canonical_uuid(field(key)?))
        .collect();

    let (device_dir, fault) = match check_folder(field("path"), row.get("id"), devices_root) {
        Ok(dir) => {
            let (claims, fault) = sim_env_uuids(devices_root, &dir);
            uuid_claims.extend(claims);
            let fault = fault.or_else(|| linked_by(devices_root, &dir));
            (dir, fault)
        }
        Err(err) => (
            PathBuf::from(field("path").unwrap_or_default()),
            Some(err.message),
        ),
    };
    // x86Sim allows names such as "Main device" that Simbox cannot use as a
    // selector. Its folder name is always usable and always unique.
    let name = field("name")
        .into_iter()
        .chain(device_dir.file_name().and_then(OsStr::to_str))
        .chain(field("id"))
        .find_map(|name| SafeSegment::new(name).ok())
        .ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::IdentityAmbiguous,
                "x86sim listed a device with no usable name, folder or id",
            )
        })?;
    // x86Sim's own pause leaves the state at "running" and adds this flag.
    let paused = row.get("paused").and_then(serde_json::Value::as_bool) == Some(true);
    Ok(InventoryRow {
        name,
        uuid_claims,
        device_dir,
        state: if paused {
            "frozen".to_owned()
        } else {
            field("state").unwrap_or("unknown").to_owned()
        },
        paused,
        runtime: field("os").map(str::to_owned),
        fault,
    })
}

fn check_folder(
    path: Option<&str>,
    id: Option<&serde_json::Value>,
    devices_root: &Path,
) -> DriverResult<PathBuf> {
    let mismatch = |message| DriverError::new(DriverErrorCode::IdentityMismatch, message);
    let path = Path::new(path.ok_or_else(|| mismatch("x86sim gave no folder for it"))?);
    let dir = phone_dir(devices_root, path)?;
    if let Some(id) = id {
        let id = id.as_str().unwrap_or_default();
        if parse_canonical_uuid(id).is_none() && dir.file_name() != Some(OsStr::new(id)) {
            return Err(mismatch("its id and folder name disagree"));
        }
    }
    Ok(dir)
}
