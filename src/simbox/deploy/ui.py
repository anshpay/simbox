"""Self-contained zero-dependency HTML console for ``simbox serve``."""

from __future__ import annotations

CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>simbox Cloud Console</title>
<style>
  :root {
    --bg: #0b0d12;
    --card: #131722;
    --border: #242b3d;
    --text: #e6ebf5;
    --muted: #93a0b8;
    --accent: #3b82f6;
    --accent-hover: #2563eb;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 16px 24px;
    border-bottom: 1px solid var(--border);
    background: #0f131c;
  }
  header h1 { margin: 0; font-size: 1.15rem; letter-spacing: 0.02em; }
  .badge {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    border: 1px solid var(--border);
    background: #1a2030;
    color: var(--text);
  }
  .badge.ok { border-color: #166534; background: #052e16; color: #86efac; }
  .badge.warn { border-color: #854d0e; background: #422006; color: #fde047; }
  .badge.err { border-color: #991b1b; background: #450a0a; color: #fca5a5; }
  main { max-width: 1080px; margin: 24px auto; padding: 0 20px 60px; }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px;
    margin-bottom: 18px;
  }
  .card h2 { margin: 0 0 10px; font-size: 1rem; }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px;
  }
  .metric {
    background: #0e121b;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
  }
  .metric .label { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; }
  .metric .value { font-size: 0.95rem; font-weight: 600; margin-top: 2px; word-break: break-word; }
  .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 10px; }
  input[type="text"], input[type="password"], input[type="url"], select {
    background: #0b0e16;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 0.9rem;
    min-width: 220px;
    flex: 1;
  }
  button {
    background: var(--accent);
    color: #fff;
    border: none;
    border-radius: 8px;
    padding: 8px 14px;
    font-size: 0.88rem;
    font-weight: 600;
    cursor: pointer;
  }
  button:hover { background: var(--accent-hover); }
  button.secondary { background: #1f2738; border: 1px solid var(--border); }
  button.secondary:hover { background: #2a344a; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .muted { color: var(--muted); font-size: 0.86rem; }
  .hidden { display: none !important; }
  .notice {
    border-left: 3px solid var(--accent);
    background: #0e1526;
    padding: 10px 14px;
    border-radius: 6px;
    font-size: 0.86rem;
    margin-top: 10px;
  }
  .notice.warn { border-left-color: var(--warn); background: #261b0a; }
  .notice.err { border-left-color: var(--err); background: #2a0f12; }
  pre {
    background: #090c12;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    overflow-x: auto;
    font-size: 0.8rem;
    color: #cbd5e1;
  }
  iframe.sim-frame {
    width: 100%;
    height: 680px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: #000;
  }
  footer {
    max-width: 1080px;
    margin: 0 auto 32px;
    padding: 0 20px;
    font-size: 0.78rem;
    color: var(--muted);
  }
</style>
</head>
<body>
<header>
  <h1>simbox Cloud Console</h1>
  <div class="row" style="margin-top:0">
    <span id="hdr-mode" class="badge">Connecting...</span>
    <button id="btn-logout" class="secondary hidden" type="button">Sign Out</button>
  </div>
</header>

<main>
  <p class="notice">
    <strong>Cloud deployment is in early testing.</strong>
    <a style="color:#93c5fd" target="_blank" rel="noopener noreferrer"
       href="https://github.com/anshpay/simbox/issues/new?template=deployment.yml">
      Feedback welcome</a>
    — tell us which provider you tried and what worked or failed. Leave out secrets and logs.
  </p>
  <section id="auth-card" class="card hidden">
    <h2>Authenticate</h2>
    <p class="muted">
      Enter your <code>SIMBOX_AUTH_TOKEN</code> to manage this self-hosted simbox instance.
    </p>
    <form id="login-form" class="row">
      <input
        id="token-input"
        type="password"
        placeholder="SIMBOX_AUTH_TOKEN"
        autocomplete="current-password"
        required
      />
      <button type="submit">Unlock Console</button>
    </form>
    <p id="auth-error" class="notice err hidden"></p>
  </section>

  <div id="dashboard" class="hidden">
    <section class="card" id="worker-card">
      <h2>Remote worker <span id="worker-state" class="badge">Checking</span></h2>
      <p id="worker-help" role="status"></p>
      <div class="row">
        <button id="worker-code">Pair worker</button>
        <button id="worker-revoke" class="secondary hidden">Revoke access</button>
      </div>
      <div class="hidden" id="worker-pair">
        <p>On your prepared Linux host, run this command and enter the code privately.</p>
        <pre id="worker-command"></pre>
        <p>Single-use code · expires in 5 minutes</p>
        <pre id="worker-secret"></pre>
      </div>
      <div id="worker-controls" class="hidden">
        <div class="row">
          <select id="remote-device" aria-label="Worker device"></select>
          <input id="remote-name" aria-label="New device name" value="iphone18" />
          <select id="remote-preset" aria-label="Worker preset"></select>
          <button id="remote-boot">Boot on worker</button>
          <button id="remote-view" class="secondary">Live view</button>
        </div>
        <div class="row">
          <button id="remote-home" class="secondary">Home</button>
          <button id="remote-freeze" class="secondary">Freeze on worker</button>
          <button id="remote-thaw" class="secondary">Thaw on worker</button>
        </div>
        <p id="remote-feedback" role="status"></p>
        <div style="text-align:center">
          <img id="remote-screen" class="hidden" alt="Worker simulator. Click to tap."
               style="max-height:70vh;max-width:100%;cursor:crosshair" />
        </div>
        <p class="muted" id="view-status"></p>
      </div>
      <p id="worker-error" role="alert"></p>
    </section>

    <section id="job-card" class="card hidden">
      <h2>Background Task</h2>
      <div class="row" style="margin-top:0">
        <span id="job-status" class="badge">idle</span>
        <span id="job-msg" class="muted"></span>
      </div>
      <p id="job-error" class="notice err hidden"></p>
    </section>

    <section class="card">
      <h2>Host Capabilities</h2>
      <div class="grid" id="cap-grid"></div>
      <div id="mode-notice" class="notice"></div>
      <div id="warnings-box"></div>
      <p id="sim-status" role="status"></p>
      <details>
        <summary>Review deployment report</summary>
        <pre id="feedback"></pre>
        <button type="button" class="secondary" id="download-report">Download report</button>
        <p class="muted">Nothing is sent automatically. Review the file before sharing it.</p>
      </details>
    </section>

    <section class="card" id="onboarding-card">
      <h2>Setup</h2>
      <p class="muted">
        Confirm that your provider keeps /data across redeploys before installing anything.
        <strong>Before uploading Xcode or fetching runtimes</strong>, check Apple's hosting and
        hardware restrictions. Using Apple software on unauthorized hosts can put your apps
        and developer membership at risk. This image contains no Apple binaries.
        <a href="https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks"
           target="_blank" rel="noopener noreferrer" style="color:#93c5fd">Apple licensing risks</a>
      </p>

      <div class="row">
        <span id="st-engine" class="badge">1. Engine</span>
        <button id="btn-install-engine" type="button">Install x86sim Engine</button>
        <button id="btn-setup-dev" class="secondary" type="button">
          Bootstrap simbox dev (no-xcode)
        </button>
      </div>

      <div class="row">
        <span id="st-runtime" class="badge">2. Runtimes</span>
        <select id="runtime-select" aria-label="Simulator runtime build">
          <option value="24B8117">
            iOS / iPadOS 27.2 (24B8117 - iPhone 18 &amp; iPad Pro M5)
          </option>
          <option value="24B91016s">
            iOS 27.2 Foldable Duo (24B91016s - iPhone Duo)
          </option>
          <option value="24S118">
            watchOS 27.2 (24S118 - Apple Watch Ultra 4)
          </option>
          <option value="24K150">
            tvOS 27.2 (24K150 - Apple TV 4K)
          </option>
        </select>
        <button id="btn-fetch-runtime" type="button">Fetch Runtime (Apple Public CDN)</button>
      </div>

      <div class="row">
        <span id="st-xcode" class="badge">3. BYO Xcode Parts</span>
        <input id="xcode-file" type="file" accept=".pkg,.xip" />
        <button id="btn-upload-xcode" type="button">Upload .pkg / .xip</button>
      </div>

      <div class="row">
        <input
          id="xcode-url"
          type="url"
          placeholder="Or paste your private https:// URL to XcodeSystemResources.pkg / Xcode.xip"
        />
        <button id="btn-fetch-xcode-url" class="secondary" type="button">
          Import from Private HTTPS URL
        </button>
      </div>
      <p id="upload-status" class="muted"></p>
    </section>

    <section class="card" id="devices-card">
      <h2>Simulator Control &amp; Live Browser View</h2>
      <div class="row">
        <input
          id="dev-name"
          type="text"
          placeholder="Device slug (e.g. iphone18)"
        />
        <select id="dev-preset" aria-label="Device preset">
          <option value="iphone-18-pro">iPhone 18 Pro</option>
          <option value="iphone-18-pro-max">iPhone 18 Pro Max</option>
          <option value="iphone-duo">iPhone Duo (Foldable)</option>
          <option value="ipad-pro-13">iPad Pro 13-inch (M5)</option>
          <option value="watch-ultra-4">Apple Watch Ultra 4</option>
          <option value="apple-tv-4k">Apple TV 4K (4th gen)</option>
        </select>
        <button id="btn-boot" type="button">Create &amp; Boot</button>
        <button id="btn-freeze" class="secondary" type="button">Freeze</button>
        <button id="btn-thaw" class="secondary" type="button">Thaw</button>
        <button id="btn-refresh" class="secondary" type="button">Refresh</button>
      </div>
      <pre id="devices-json">[]</pre>
      <div id="sim-view-wrap" class="hidden">
        <div class="row" style="margin-bottom:10px">
          <span class="badge ok">Stream service detected</span>
          <a href="/sim/" target="_blank" rel="noopener" style="color:#93c5fd;font-size:0.86rem">
            Open Simulator in New Tab
          </a>
        </div>
        <iframe id="sim-frame" class="sim-frame" title="Live simbox simulator stream"></iframe>
      </div>
    </section>
  </div>
</main>

<footer>
  <p>
    <strong>simbox</strong> is an independent MIT-licensed open-source project and is not
    affiliated with, endorsed by, or sponsored by Apple Inc. This deployment contains zero
    proprietary Apple software; users are solely responsible for obtaining Apple developer
    tools through official channels and complying with applicable license agreements.
  </p>
</footer>

<script>
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const say = (id, text) => { $(id).textContent = text; };
  const show = (id, visible) => $(id).classList.toggle("hidden", !visible);
  const isHidden = (id) => $(id).classList.contains("hidden");
  let pollTimer = null;

  function setBadge(id, text, kind) {
    say(id, text);
    $(id).className = "badge " + kind;
  }

  function addBox(container, className, text = "") {
    const box = document.createElement("div");
    box.className = className;
    box.textContent = text;
    container.appendChild(box);
    return box;
  }

  async function readFailure(resp) {
    const data = await resp.json().catch(() => ({}));
    return data.error;
  }

  async function apiFetch(path, opts = {}) {
    const headers = { "X-Simbox-Request": "1", ...opts.headers };
    const resp = await fetch(path, { ...opts, headers, credentials: "same-origin" });
    const data = await resp.json().catch(() => ({
      ok: false,
      error: "HTTP " + resp.status,
    }));
    if (resp.status === 401) {
      showAuth();
      throw new Error(data.error || "Authentication required");
    }
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || ("Request failed (HTTP " + resp.status + ")"));
    }
    return data;
  }

  const post = (path, data = {}) => apiFetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  const workerPost = (path, data) => post("/api/worker/" + path, data);

  let workerTimer, expiry, refreshId = 0, generation = 0, viewing = false;
  let lastFrameEtag = null, frameObjectUrl = null;
  let pairingId = 0, controlId = 0;
  const device = $("remote-device"), screen = $("remote-screen");
  for (const option of $("dev-preset").options) $("remote-preset").add(option.cloneNode(true));

  function hideCode() {
    clearTimeout(expiry);
    say("worker-secret", "");
    show("worker-pair", false);
  }

  function stopView() {
    generation++;
    viewing = false;
    lastFrameEtag = null;
    if (frameObjectUrl) {
      URL.revokeObjectURL(frameObjectUrl);
      frameObjectUrl = null;
    }
    screen.removeAttribute("src");
    show("remote-screen", false);
    say("remote-view", "Live view");
    say("view-status", "");
  }

  function selectDevice() {
    controlId++;
    stopView();
    say("remote-feedback", "");
    for (const id of ["remote-name", "remote-preset"]) show(id, !device.value);
    for (const op of ["view", "home", "freeze", "thaw"]) $("remote-" + op).disabled = !device.value;
  }
  device.onchange = selectDevice;

  const WORKER_HINTS = {
    ready: "Select a device or create one. Open Live view after boot, then click to tap.",
    busy: "Worker task in progress.",
    unavailable: "Use a host with working Darling namespaces.",
    "install-engine": "Install x86sim on the worker.",
    "setup-required": "Finish runtime and Xcode setup on the worker.",
    "boot-blocked": "Run simbox native status on the worker to check boot requirements.",
    "check-failed": "Check simbox native status on the worker.",
  };

  function offlineHelp(state, allowed) {
    if (state.paired) {
      return "Run simbox serve worker again on the paired host. It reconnects automatically.";
    }
    if (!state.enabled) return "Enable console authentication to pair a worker.";
    if (!allowed) return "Open this console over HTTPS or via 127.0.0.1 to pair.";
    return "Run simulators on your own compatible Linux host. " +
      "Set up x86sim and your licensed assets there first. " +
      "Anyone signed in here can view and control its devices.";
  }

  function renderWorkerReport(report) {
    let help = WORKER_HINTS[report.simulator] || "Checking simulator…";
    if (report.job) help += " Last task: " + report.job;
    if (report.job === "failed") help += ". Check worker logs.";
    say("worker-help", help);
    $("remote-boot").disabled = report.simulator !== "ready";
    const devices = Array.isArray(report.devices) ? report.devices : [];
    const signature = JSON.stringify(devices);
    if (device.dataset.list === signature) return;
    const old = device.value;
    device.replaceChildren(...devices.map(d => new Option(d.name + " · " + d.state, d.name)),
                           new Option("New device", ""));
    if (device.dataset.list && [...device.options].some(o => o.value === old))
      device.value = old;
    if (!device.dataset.list || old !== device.value) selectDevice();
    device.dataset.list = signature;
  }

  async function refreshWorker() {
    const requestId = ++refreshId;
    clearTimeout(workerTimer);
    if (isHidden("dashboard")) return;
    try {
      const state = await apiFetch("/api/worker/status");
      if (requestId !== refreshId || isHidden("dashboard")) return;
      const local = ["127.0.0.1", "[::1]"].includes(location.hostname);
      const allowed = state.enabled && (local || location.protocol === "https:");
      show("worker-code", !state.paired && allowed);
      show("worker-revoke",
           state.paired || $("worker-code").disabled || $("worker-secret").textContent);
      if (state.paired) hideCode();
      const label = state.online ? "Online" : state.paired ? "Offline" : "Not paired";
      setBadge("worker-state", label, state.online ? "ok" : "warn");
      show("worker-controls", state.online);
      if (state.online) {
        renderWorkerReport(state.report || {});
      } else {
        stopView();
        say("worker-help", offlineHelp(state, allowed));
      }
      if (state.enabled) workerTimer = setTimeout(refreshWorker, 2000);
    } catch (err) {
      if (requestId !== refreshId) return;
      stopView();
      setBadge("worker-state", "Connection lost", "warn");
      show("worker-controls", false);
      workerTimer = setTimeout(refreshWorker, 3000);
    }
  }
  $("worker-code").onclick = async () => {
    const id = ++pairingId;
    $("worker-code").disabled = true;
    hideCode();
    try {
      say("worker-error", "");
      const data = await workerPost("code");
      if (id !== pairingId || isHidden("dashboard")) return;
      hideCode();
      say("worker-command", "simbox serve worker --pair " + location.origin);
      say("worker-secret", data.code);
      show("worker-pair", true);
      show("worker-revoke", true);
      expiry = setTimeout(hideCode, 300000);
    } catch (err) {
      if (id === pairingId) say("worker-error", err.message);
    } finally {
      if (id === pairingId) $("worker-code").disabled = false;
    }
  };
  $("worker-revoke").onclick = async () => {
    ++pairingId;
    ++controlId;
    $("worker-code").disabled = true;
    $("worker-revoke").disabled = true;
    try {
      stopView();
      hideCode();
      await workerPost("revoke");
      say("worker-error", "");
      delete device.dataset.list;
      refreshWorker();
    } catch (err) {
      say("worker-error", err.message);
    } finally {
      $("worker-code").disabled = false;
      $("worker-revoke").disabled = false;
    }
  };
  const targetName = () => device.value || $("remote-name").value.trim();
  $("remote-name").oninput = () => {
    controlId++;
    say("remote-feedback", "");
  };
  async function control(op, extra = {}) {
    const id = ++controlId, name = targetName();
    const feedback = (text) => {
      if (id === controlId && name === targetName()) say("remote-feedback", text);
    };
    try {
      feedback("Sending…");
      await workerPost("action", { op, name, ...extra });
      feedback(op === "boot" ? "Boot requested. Check device state." : "Sent");
    } catch (err) {
      feedback(err.message);
    }
  }
  $("remote-boot").onclick = () => control("boot", { preset: $("remote-preset").value });
  for (const op of ["home", "freeze", "thaw"]) $("remote-" + op).onclick = () => control(op);
  screen.onclick = e => {
    const rect = screen.getBoundingClientRect();
    control("tap", { x: Math.floor(e.offsetX * screen.naturalWidth / rect.width),
                     y: Math.floor(e.offsetY * screen.naturalHeight / rect.height) });
  };
  $("remote-view").onclick = async () => {
    if (viewing) return stopView();
    const name = device.value;
    if (!name) return;
    viewing = true;
    const current = ++generation;
    say("remote-view", "Stop view");
    say("view-status", "Waiting for first frame…");
    while (current === generation) {
      try {
        const headers = { "X-Simbox-Request": "1" };
        if (lastFrameEtag) headers["If-None-Match"] = lastFrameEtag;
        const response = await fetch(
          "/api/worker/frame?name=" + encodeURIComponent(name),
          { method: "GET", headers, credentials: "same-origin" }
        );
        if (current !== generation) return;
        if (response.status === 304) {
          lastFrameEtag = response.headers.get("ETag") || lastFrameEtag;
        } else if (response.status === 401) {
          showAuth(await readFailure(response) || "Authentication required");
          return;
        } else if (!response.ok) {
          throw new Error(await readFailure(response) ||
                          "Request failed (HTTP " + response.status + ")");
        } else {
          const blob = await response.blob();
          if (current !== generation) return;
          const previousUrl = frameObjectUrl;
          frameObjectUrl = URL.createObjectURL(blob);
          lastFrameEtag = response.headers.get("ETag");
          screen.src = frameObjectUrl;
          show("remote-screen", true);
          if (previousUrl) URL.revokeObjectURL(previousUrl);
        }
        if (!isHidden("remote-screen"))
          say("view-status", "Live snapshots · Click the screen to tap");
      } catch (err) {
        if (current !== generation) return;
        stopView();
        say("view-status", err.message);
        return;
      }
      await new Promise(resolve => setTimeout(resolve, 350));
    }
  };

  function stopPolling() {
    clearInterval(pollTimer);
    pollTimer = null;
  }

  function showAuth(msg) {
    pairingId++;
    controlId++;
    $("worker-code").disabled = false;
    refreshId++;
    clearTimeout(workerTimer);
    hideCode();
    stopView();
    stopPolling();
    $("sim-frame").removeAttribute("src");
    show("auth-card", true);
    show("dashboard", false);
    show("btn-logout", false);
    setBadge("hdr-mode", "Locked", "warn");
    if (msg) say("auth-error", msg);
    show("auth-error", msg);
  }

  let deviceDefaultsApplied = false;
  function applyDeviceDefaults(config) {
    const preset = $("dev-preset");
    const configured = config.default_preset;
    if (configured) {
      if (![...preset.options].some(o => o.value === configured)) {
        preset.add(new Option(configured, configured));
      }
      preset.value = configured;
    }
    $("dev-name").value = config.default_device || "";
    deviceDefaultsApplied = true;
  }

  function renderCapabilities(caps) {
    const devOnly = caps.mode === "dev-only";
    setBadge("hdr-mode", (caps.platform_hint || "linux") + " - " + (caps.mode || "unknown"),
             devOnly ? "warn" : "ok");
    const grid = $("cap-grid");
    grid.replaceChildren();
    for (const [label, value] of [
      ["Platform / Arch", (caps.platform_hint || "?") + " (" + (caps.arch || "?") + ")"],
      ["Mode", caps.mode || "unknown"],
      ["Darling Namespaces", caps.userns_available ? "Available" : "Blocked"],
      ["KVM device", caps.kvm_available ? "Accessible" : "Unavailable"],
      ["GPU hint", caps.gpu_vendor || "cpu"],
      ["Memory", caps.mem_total_mb != null
        ? (caps.mem_available_mb ?? "?") + " / " + caps.mem_total_mb + " MiB free" : "Unknown"],
      ["Disk Free", caps.disk_free_gb != null ? caps.disk_free_gb + " GiB" : "Unknown"],
    ]) {
      const metric = addBox(grid, "metric");
      addBox(metric, "label", label);
      addBox(metric, "value", value);
    }
    say("mode-notice", caps.mode_reason || "");
    $("mode-notice").className = "notice" + (devOnly ? " warn" : "");
    $("warnings-box").replaceChildren();
    for (const warning of caps.warnings || []) {
      addBox($("warnings-box"), "notice warn", warning);
    }
  }

  function renderJob(job) {
    show("job-card", job);
    if (!job) return;
    const kinds = { succeeded: "ok", failed: "err" };
    setBadge("job-status", job.kind + ": " + job.status, kinds[job.status] || "warn");
    say("job-msg", job.message || "");
    if (job.error) say("job-error", job.error + (job.hint ? " -- " + job.hint : ""));
    show("job-error", job.error);
  }

  function renderStatus(data) {
    const config = data.config;
    if (!deviceDefaultsApplied && config) applyDeviceDefaults(config);
    show("auth-card", false);
    show("dashboard", true);
    if (config && config.auth_enabled) show("btn-logout", true);

    const caps = data.capabilities || {};
    const onb = data.onboarding || {};
    renderCapabilities(caps);
    for (const [id, ready, yes, no] of [
      ["st-engine", onb.engine_installed, "1. Engine Ready", "1. Engine Missing"],
      ["st-runtime", onb.runtimes_ready, "2. Runtimes Ready", "2. No Runtime Yet"],
      ["st-xcode", onb.xcode_parts_ready, "3. Xcode Parts Ready", "3. BYO Xcode Parts Needed"],
    ]) setBadge(id, ready ? yes : no, ready ? "ok" : "warn");

    const explanations = {
      "unavailable": "Local simulators are unavailable here. You can still try developer setup.",
      "busy": "Setup is in progress.",
      "install-engine": "Install the engine to check simulator requirements.",
      "check-failed": "Simulator check failed. " + (onb.readiness_error || ""),
      "setup-required": "Finish simulator setup. " + (onb.missing_assets || []).join(", "),
      "boot-blocked": "Boot checks have not passed. " + (onb.boot_blockers || []).join(", "),
      "ready": "Simulator checks passed. Choose a device to boot.",
    };
    say("sim-status", explanations[data.simulator] || "Simulator status unknown");
    say("feedback", JSON.stringify(data.feedback_report, null, 2));
    const devices = onb.devices || [];
    say("devices-json", JSON.stringify(devices, null, 2));

    show("sim-view-wrap", onb.upstream_running);
    if (onb.upstream_running && !$("sim-frame").getAttribute("src")) {
      $("sim-frame").setAttribute("src", "/sim/");
    }
    renderJob(data.active_job || data.last_job);

    const busy = Boolean(data.active_job || data.upload_in_progress);
    const noSimulator = caps.mode === "dev-only";
    const disable = (ids, off) => { for (const id of ids) $(id).disabled = off; };
    disable(["btn-install-engine"], busy);
    disable(["btn-setup-dev"], busy || !onb.engine_installed);
    disable(["btn-fetch-runtime", "btn-upload-xcode", "btn-fetch-xcode-url"],
            busy || noSimulator || !onb.engine_installed);
    disable(["btn-boot"], busy || noSimulator || data.simulator !== "ready");
    disable(["btn-freeze", "btn-thaw"], busy || noSimulator || !devices.length);

    if (!busy) stopPolling();
    else if (!pollTimer) pollTimer = setInterval(refreshStatus, 2500);
  }

  $("download-report").onclick = () => {
    const link = document.createElement("a");
    const blob = new Blob([$("feedback").textContent], {type: "application/json"});
    link.href = URL.createObjectURL(blob);
    link.download = "simbox-deployment.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };

  async function loadStatus() {
    renderStatus(await apiFetch("/api/status", { method: "GET" }));
    refreshWorker();
  }
  const refreshStatus = () => { loadStatus().catch(() => {}); };

  $("login-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await post("/api/auth/login", { token: $("token-input").value });
      $("token-input").value = "";
      await loadStatus();
    } catch (err) {
      showAuth(err.message);
    }
  };

  $("btn-logout").onclick = async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch (_err) {}
    showAuth();
  };

  const deviceName = () => ({ name: $("dev-name").value.trim() });
  for (const [id, action, body] of [
    ["btn-install-engine", "install-engine", () => ({})],
    ["btn-setup-dev", "setup-dev", () => ({ mode: "no-xcode" })],
    ["btn-fetch-runtime", "fetch-runtime", () => ({ build_id: $("runtime-select").value })],
    ["btn-fetch-xcode-url", "setup-xcode-url", () => ({ url: $("xcode-url").value.trim() })],
    ["btn-boot", "boot-device", () => ({ ...deviceName(), preset: $("dev-preset").value })],
    ["btn-freeze", "freeze-device", deviceName],
    ["btn-thaw", "thaw-device", deviceName],
  ]) $(id).onclick = async () => {
    say("upload-status", "");
    try {
      await post("/api/actions/" + action, body());
      await loadStatus();
    } catch (err) {
      say("upload-status", "Error: " + err.message);
    }
  };
  $("btn-refresh").onclick = refreshStatus;

  $("btn-upload-xcode").onclick = async () => {
    const file = $("xcode-file").files[0];
    if (!file) {
      say("upload-status", "Select XcodeSystemResources.pkg or Xcode.xip first.");
      return;
    }
    const sizeMb = Math.round(file.size / (1024 * 1024));
    say("upload-status", "Uploading " + file.name + " (" + sizeMb + " MiB)...");
    try {
      await apiFetch("/api/actions/upload-xcode", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Simbox-Filename": encodeURIComponent(file.name),
        },
        body: file,
      });
      say("upload-status", "Uploaded. Extracting Apple simulator parts...");
      await loadStatus();
    } catch (err) {
      say("upload-status", "Upload failed: " + err.message);
    }
  };

  loadStatus().catch((err) => {
    if (isHidden("auth-card")) showAuth(err.message);
  });
})();
</script>
</body>
</html>
"""
