# Common Review Issues & Engineering Guardrails

This file records every recurring or notable finding caught by **Gemini 4 Neon (XHigh)** reviews and **CodeRabbit** across `simbox` PRs. **Every agent implementing or modifying code in `simbox` MUST read this file before writing code and verify none of these patterns are reintroduced.**

---

## 1. Subprocess, CLI & Option-Injection Safety
- **Always validate user- or config-supplied positional args before invoking `git`, `ssh`, `scp`, `reims-ctl`, etc.:**
  - Reject leading `-`, NUL/whitespace/control characters, `..`, `//`, and shell metacharacters.
  - Always pass `--` before positional operands (`git fetch --depth 1 origin -- <ref>`, `ssh ... -- user@host cmd`, `scp ... -- src dst`).
- **Always check binary existence (`shutil.which("git")`, `shutil.which("bash")`, etc.)** before executing subprocesses so missing binaries produce structured `SimboxError` messages with hints rather than `FileNotFoundError`.
- **Always force `LC_ALL=C` in subprocess `env`** whenever parsing human-readable tool output (`ldd`, `ldconfig`, `vulkaninfo`, `reims-ctl`, etc.), and always check `proc.returncode` before trusting stdout.
- **Reject conflicting or empty CLI flags explicitly** with `SimboxError` (e.g., `"master" if args.ref is None else args.ref` instead of `args.ref or "master"` so `--ref ""` is caught, not silently defaulted).

## 2. Error Translation & `--json` Output Discipline
- **Never let raw `OSError`, `PermissionError`, `UnicodeDecodeError`, or `http.client.HTTPException` escape CLI commands as raw Python tracebacks:**
  - Translate expected filesystem, network, and parsing failures into structured `SimboxError` subclasses with actionable `hint` strings.
  - Catch `http.client.HTTPException` alongside `urllib.error.URLError`, `TimeoutError`, `OSError`, `UnicodeDecodeError`, and `ValueError` in all HTTP/urllib call sites.
  - Always include `"ok": False` in CLI `--json` error payloads alongside `"error"` and `"type"`.

## 3. Archive Extraction & Remote Path Safety
- **Never join remote strings (`tag_name`, `asset.name`, VM/snapshot names) directly into paths** without strict single-segment validation (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`) and parent-directory containment verification.
- **Hardened tar extraction (`tarfile`):**
  - Reject backslashes (`\`) outright in both `member.name` and `member.linkname` (prevents POSIX depth-spoofing symlink escapes).
  - Allow `.` / `./` only if `member.isdir()` and exclude it from extracted `safe_members`.
  - Reject duplicate normalized paths / target paths and special nodes (devices, FIFOs).
  - Always extract with `filter="data"` (never `filter="tar"`), enforce max member count & uncompressed byte caps, and run a post-extraction `os.walk(..., followlinks=False)` verifying every extracted symlink resolves inside `dest_root`.

## 4. Network & Download Hardening
- **Validate URLs AND every HTTP 30x redirect target** with a custom `HTTPRedirectHandler` enforcing `https://` only, no userinfo (`user:pass@`), strict hostname allowlist, and a redirect hop cap (`<= 5`); close redirected `fp` on rejection.
- **Bound every response read** by both `max_bytes` and a wall-clock `time.monotonic()` deadline, and always unlink incomplete destination files in `finally` (including on `KeyboardInterrupt`).
- **Prefer stable releases over prereleases by default** (explicit `--prerelease` opt-in), sort defensively with `(published_at or "")`, and fetch `/releases/tags/<quoted_tag>` directly when a tag is pinned.

## 5. Atomic Filesystem Operations & Rollback Safety
- **Use `os.path.lexists(path)` instead of `path.exists()`** whenever dangling symlinks matter (including before creating `.bak` backups — never overwrite an existing pristine `.bak` on subsequent upgrades).
- **Preserve existing backups on rollback failure:** If restoring a backup fails during an activation/upgrade rollback, NEVER let the outer `finally` delete the backup (or its staging parent), AND always suppress `OSError` when cleaning up the broken target before renaming the backup back so the restore always runs; keep the backup intact and report its exact preserved path in the error message.
- **Validate target configs BEFORE mutating live EFI/system directories:** Parse and validate `config.plist` and build `updated_bytes` before installing/swapping kexts in `EFI/OC/Kexts/`, and copy the original file's `stat.S_IMODE` onto `.bak` backups too.
- **Never mutate target directories or live EFI kexts in-place:** Reject both `out_dir.is_relative_to(src_dir)` AND `src_dir.is_relative_to(out_dir)`, AND refuse to replace an existing non-empty `out_dir` unless verified as a prior `simbox` overlay (prevents wiping `~/Desktop` or unrelated folders). Stage everything into a sibling temp directory (`tempfile.mkdtemp(prefix=".simbox-stage-", dir=dest.parent)`), verify hashes inside staging, wrap BOTH the backup rename AND replacement rename inside the rollback `try/except`, delete backups ONLY after commit succeeds (including across multi-kext + `config.plist` transactions), and preserve/report backup paths if restore fails.
- **Avoid FD leaks and double-closes with `os.fdopen`:** Open `try:` immediately after `os.open`, wrap `os.fdopen(fd, ...)` in its own `with` block setting `fd = -1` on the first line *before* opening any second file (never pair `os.fdopen(fd)` and `dst.open()` in a single `with` statement).
- **Avoid downtime windows on atomic directory replacement:** Prefer Linux `renameat2(RENAME_EXCHANGE)` when replacing an existing directory, and `os.fsync()` parent directories after `os.replace` for crash durability.
- **Preserve file permissions and disallow `NaN`/`Infinity` (`allow_nan=False`)** in atomic JSON/file writers (`stat.S_IMODE`).
- **Clean up stale activation links and temporary patches:** Remove `engine/current` when switching to `--from-source`, and always restore patched upstream scripts (e.g., `scripts/install-ctl.sh`) in a `finally:` block so `reims-ctl update` never sees a dirty checkout.

## 6. Numeric, Input, Image & Parser Edge Cases
- **Reject `bool` wherever `int`/`float` is expected** (`isinstance(x, bool)` is `True` for `int` in Python!), and reject `math.isnan()` / `math.isinf()` / `<= 0` before integer casts, comparisons (`NaN > X` is `False`!), or division.
- **Cap user-supplied loop/sample counts** (e.g., `--samples <= 100`) and unlink temp artifacts per iteration so disk never grows unbounded.
- **Guard against missing system probes (`/proc/meminfo`, `shutil.disk_usage`, `vulkaninfo`):** Never pass fallback `0.0` values into validators that raise on `<= 0`; surface explicit `Severity.FAIL` checks instead.
- **Stop section-based CLI parsers at the next section header** (`vulkaninfo --summary`), validate parsed entries have required fields, anchor version regexes with trailing boundary lookaheads so `7.2abc` never matches `7.2.0`, and never let broad regexes (like `\bdriver\s+` or case-insensitive `\bFATAL\b`) match command headers or routine info logs.
- **Filter `ldconfig -p` by native 64-bit ABI qualifier** (`x86-64` / `aarch64`), not only `/lib32/` paths (Fedora/RHEL place 32-bit libs in `/usr/lib/`), and include Debian/Ubuntu multiarch `/usr/lib/x86_64-linux-gnu/` paths when probing shared libs.
- **Validate PNG images strictly per RFC 2083:** Check valid `(color_type, bit_depth)` pairs, `IEND` length `== 0` AND `IEND` is the exact end of file (`crc_end == len(data)`), validate all 4 chunk-type bytes are ASCII letters before checking the ancillary bit, reject unknown critical chunks (uppercase first byte / bit 5 clear), permit multiple `IDAT` chunks while requiring them to be consecutive, require `PLTE` before `tRNS` when both exist and bound grayscale/RGB `tRNS` sample values by `(1 << bit_depth) - 1`, `S_ISREG` bounded read, `PLTE` palette decoding (`color_type == 3`, `<= 1 << bit_depth` entries), honor alpha (`color_type` 4/6) and `tRNS` so fully transparent pixels don't count as visible content, preserve full 16-bit values for 16-bit comparisons, compute exact `expected_raw_bytes` upfront (including all 7 Adam7 passes for `interlace == 1`), cap decompression at `min(max_bytes, expected_raw_bytes) + 1`, require `decomp.eof` and exact byte count, and unfilter all bit depths (`1/2/4/8/16`) instead of using raw-byte heuristics.
- **Verify regex patches actually match:** When patching an upstream script (e.g., `QEMU_CONFIGURE=(...)`), capture the exact target block separately from surrounding comments, allow `(` boundary before flags (`(?<=[\s(])--enable-spice(?=\s|\)|$)`), and raise an error if the expected block is missing rather than silently returning no-op.

## 7. Upstream Tool Alignment (`reims-vgpu` & macOS Guests)
- **Verify real upstream layouts against `steelbrain/reims-vgpu`:**
  - `reims-vgpu-compile` lives beside QEMU (`qemu/bin/reims-vgpu-compile` or `$XDG_DATA_HOME/reims-ctl/qemu/current/bin/reims-vgpu-compile`) — never relocate it to `bin/`.
  - Respect `$XDG_DATA_HOME`, `REIMS_CTL_DATA_DIR`, `REIMS_CTL_CONFIG_DIR`, and `vms.toml` (`reims-ctl list --json` returns exact `dir` and `state`), and prioritize managed/`reims-ctl` QEMU binaries ahead of stock distro `/usr/bin/qemu-*`.
  - Prebuilt Ubuntu `reims-vgpu` archives link `libssl.so.4` (Ubuntu OpenSSL 4); Arch Linux's `spice` package also requires OpenSSL 4, so Arch native source builds should configure QEMU with `--disable-spice --enable-spice-protocol` when host OpenSSL is 3.x.
  - **QMP socket discovery & single-client rule:** `reims-ctl` uses `<vm_dir>/qmp.sock` only when `< 100` bytes; otherwise it places `<fnv1a64(realpath(vm_dir)):016x>.qmp` under `$XDG_RUNTIME_DIR/reims-ctl` (fallback `$TMPDIR/reims-ctl-<uid>`, `/tmp/reims-ctl-<uid>`). QEMU serves only **one** QMP client at a time — always use short-lived connect→execute→close sessions, assign `self._sock` immediately after creation, and close sockets on any framing/timeout error.
  - **QEMU HID clicks:** Never combine button `down: True` and `down: False` in one `input-send-event` call (QEMU cancels them before sync) — always send press and release as two separate QMP commands.
  - **`reims-ctl create` & `reims-restore finish-eacs`:** ARM64 VMs on x86-64 hosts require `--ipsw` and forbid `--disk`; `--disk-size` conflicts with `--disk`; `--extra-args` only exists on `reims-ctl set`, NOT `reims-ctl create`; `reims-restore finish-eacs` exits with **code 1** on recoverable retry (`"boot it once more"` / `"then finish again"` on stderr).
  - **`reims-ctl snapshot list` format:** Empty message is `<name> has no snapshots: ...`, external disk footer is `not in snapshots: ...`, and header is `name  taken  space` — parse timestamps (`YYYY-MM-DD HH:MM:SS`) from the right so multi-space snapshot names survive intact.
  - **Stale `qemu.pid`, log rotation, and `KeyboardInterrupt` cleanup:** `reims-ctl` leaves `qemu.pid` on disk after QEMU exits and verifies liveness via `/proc/{pid}/cmdline` containing the VM's `pidfile` (never return `True` on `PermissionError` or missing `/proc/{pid}/stat`). Snapshot pre-start `(st_ino, st_size, first_line)` of `serial.log`/`qemu.log` before `start_vm` so stale logs never false-trigger, read both head (64 KiB) and tail (8 MiB) of `qemu.log` so startup GPU info isn't lost on long runs, and wrap VM monitoring loops in `try ... except BaseException:` to stop orphaned QEMU processes on `KeyboardInterrupt`.
  - **OpenCore `NVRAM -> Add` requires `NVRAM -> Delete`:** In OpenCore `config.plist`, adding `boot-args` under `NVRAM -> Add -> 7C436110-AB2A-4BBB-A880-FE41995C9F82` will NOT overwrite pre-existing firmware NVRAM `boot-args` unless `"boot-args"` is also added to `NVRAM -> Delete -> 7C436110-AB2A-4BBB-A880-FE41995C9F82` (without removing other delete entries).
  - **Shell `CDPATH` hygiene:** Always clear `CDPATH=` when capturing `SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd -P)"` so a user's `CDPATH` never prints extra path lines into `SCRIPT_DIR`.
  - **Retain incremental log-polling evidence separately from bounded tails:** When polling long-running VM logs, scan new bytes incrementally and keep attempt-local counters/flags so early markers (like the first Ambrosia early-console banner) never scroll off the bounded diagnostic tail.
  - **Always capture/validate screenshots at a unique per-run temp path first:** Resolve `capture_dir` before `tempfile.mkstemp(...)`, compare paths with `os.path.samefile` (not lexical `Path != Path`, which deletes valid files through symlinked `SIMBOX_HOME`!), and publish to `--out` via `os.replace` *only after* validation succeeds.
  - **Use `[0-9]` (or `re.ASCII`) instead of `\d` in strict version/numeric regexes** so Unicode digits never pass OpenCore/Darwin kernel version validation.
  - **Avoid overlapping regex quantifiers (ReDoS):** Never pair `\s+` next to `[^:\r\n]+` or `\s*` next to `[^:\r\n]*` on large log chunks — make character classes disjoint and add cheap substring pre-checks so worst-case 256 KiB space runs finish in <5ms.
  - **Catch all malformed-XML `plistlib.loads` exceptions:** Always catch `(plistlib.InvalidFileException, ValueError, TypeError, AttributeError, IndexError, LookupError, xml.parsers.expat.ExpatError)` — CPython raises `AttributeError`/`TypeError` on malformed `<date>`, `IndexError` on top-level `<key>`, and `LookupError` on unknown XML encodings!
- **macOS Guest Shell & `simctl` Rules:**
  - **macOS BSD `chmod` rejects `--` after the mode:** Never run `chmod 700 -- <path>` or `chmod -R u+w -- <path>` on macOS (BSD `chmod` treats `--` as a filename!). Always put `--` *before* the mode: `chmod -- 700 <path>` and `chmod -R -- u+w <path>`.
  - macOS ships `/bin/bash` **3.2** (never use Bash 4+ features, and remember double-quoted `"${s//\\/\\\\}"` fails in Bash 3.2 — test scripts with `bash -O compat32 -n` and `shopt -s compat32 && source "$1"`!).
  - macOS always ships `/usr/bin/python3` as an `xcselect` stub that exits 1 without Xcode/CLT — ALWAYS probe `python3 -c 'import sys' >/dev/null 2>&1`, never `command -v python3`!
  - Apple Xcode/CLT's `/usr/bin/python3` is **Python 3.9.6** — any inline Python inside guest scripts MUST start with `from __future__ import annotations` (or avoid PEP 604 `X | Y` and `list[str]` runtime annotations).
  - Never wrap `yield` inside a setup `try ... except OSError` block in `@contextlib.contextmanager` (or body `OSError`s will be misreported as lock/setup failures).
  - Never pass large `simctl --json` payloads through environment variables (`ARG_MAX` risk); run `xcrun simctl` directly inside Python and filter device types against the selected runtime's `supportedDeviceTypes`.
  - Always run `xcrun simctl bootstatus <udid> -b` after booting a simulator before screenshotting so SpringBoard finishes initializing, and never override explicit `--app`/`--bundle-id` launches with a default `--url`.
  - `xcrun simctl install` requires an unpacked `.app` bundle (not raw `.ipa`), and symlinked `.app` paths must be resolved or uploaded under a fixed safe basename (`app.app`).
  - Package guest scripts as Python package data (`src/simbox/guest/*.sh` via `importlib.resources`) so wheel installs work outside a git checkout.

## 8. SSH, SCP & Local State Hardening
- **Validate paths for NUL/CR/LF BEFORE calling `Path.resolve()`** (otherwise `lstat()` raises raw `ValueError: embedded null character in path`).
- **Validate SSH/SCP config paths AFTER `expanduser()`** (including default `SIMBOX_HOME/known_hosts`!) against control chars, `"`, `%`, and OpenSSH `${...}` env expansions; always double-quote SSH config path tokens (escaping `\`) so apostrophes (`O'Brien`) and spaces parse literally, while keeping direct `-i` argv unquoted.
- **Bracket IPv6 hosts (`user@[::1]:/path`) in SCP arguments**, pass `-o IdentitiesOnly=yes` when `-i` is set, and pass `-F /dev/null` for automated SSH control so user `~/.ssh/config` `Host *` stanzas never interfere.
- **Keep recursive `.app` bundle uploads inside the bundle:** Validate input suffix (`.app`) before resolving a top-level symlink, walk all entries with `followlinks=False` resolving symlinks **component-by-component** (rejecting immediately if *any* intermediate hop escapes the bundle root — catches escape-and-reenter chains AND symlink loops, since `Path.resolve(strict=False)` silently ignores cycles!), strip special bits (`& 0o777`), set `| 0o700` on tarred dirs + `chmod -R u+w` before `rm -rf` cleanup (so `0o555` dirs never strand temp files), open regular files with `O_NOFOLLOW | O_NONBLOCK`, and unlink partial tar archives on error.
- **Use short independent staging basenames** (e.g., `.simbox-<hex>.tmp` in `dest.parent`, never appending suffixes to `dest.name`) to avoid >255-byte component failures.
- **Isolate local and remote cleanup in separate `finally` blocks** and log warnings naming leftover guest paths on cleanup failure without masking primary results or errors.
- **Wrap `known_hosts.parent.mkdir` in its own `OSError -> SshError` handler** and never clamp `wait_ready()` probe timeout above the remaining wait budget.
- **Lock `state.json` read-modify-write mutations** with `fcntl.flock` and validate types (`bool` before `int()`, `isinstance(forwards, list)`, valid `ssh_user`) in `from_dict` / `load_state`.

## 9. Test Isolation & Determinism
- **Never let unit tests depend on real host state** (`HOME`, `XDG_DATA_HOME`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`, `SIMBOX_HOME`, `REIMS_CTL_DATA_DIR`, `REIMS_CTL_CONFIG_DIR`, `/opt/reims-vgpu`, `$PATH`, `BASH_ENV`, `$TMPDIR`, `/sbin/ldconfig`, `/proc/*`, or real network). Isolate via `tests/conftest.py`, pass explicit `dir="/tmp"` for `AF_UNIX` socket temp dirs, use `shopt -s compat32 && source "$1"` (never `;` or string-interpolated paths), and avoid assuming pytest's `tmp_path` has no spaces.

## 10. Real-World Live Verification Lessons (macOS 26/27 & iOS Simulator)
- **First iOS Simulator runtime boot builds `dyld_sim` shared cache:** The first boot of an iOS Simulator runtime triggers a one-time `update_dyld_sim_shared_cache` pass (~4.5 GB, ~2–4 min). Avoid concurrent disk I/O contention until cache generation finishes before snapshotting `iphone26-ready`.
- **`simctl list devices` reports `Booted` before SpringBoard/DataMigration completes:** Immediately after `simctl boot`, `simctl list devices` reports `Booted` while `BackBoard`, `Data Migration`, and `SpringBoard` are still starting — skipping `bootstatus` causes `open_url` timeouts. Always wait on `xcrun simctl bootstatus <udid> -b` unconditionally (even when state is already `Booted`), and allow a post-launch settle window (`--settle`, default `2.0s`) before screenshotting so Safari/apps render past their black launch frame.
- **Native `arm64` (`macos27-arm64`) vs. fast KVM (`macos26-x64`) split:** Apple's live simulator catalog (`index2.dvtdownloadableindex`) ships all `iOS 27.1+` runtimes (`iPhone Duo` / `iPhone19,4`) as `arm64`-only, and Xcode 27.2 `CoreSimulator`/`simctl`/`SimMetalHost` are `arm64e`-only. Because `hao-runtime` refuses `MAP_JIT` (`bridge: REFUSED`), `macos27-arm64` (`4 vCPUs`) is required for native iPhone Duo Simulator while `macos26-x64` (KVM) is the fast 60fps daily driver.
- **ARM64 TCG vCPU limit on x86-64 Linux:** `macos27-arm64` should use `4 vCPUs` (matching upstream `reims-vgpu` PR 203); `8 vCPUs` under ARM64 TCG stalls before display `IOSurface 4` handoff, whereas `4 vCPUs` boots cleanly to macOS 27.2.1 Golden Gate Setup Assistant with Metal 3.
