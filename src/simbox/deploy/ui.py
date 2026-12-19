"""Self-contained zero-dependency HTML console for ``simbox serve``."""

from __future__ import annotations

HANDOFF_PANEL = """
    <section class="card" id="handoff">
      <h2>Synthetic counter only</h2>
      <p>Trusted console operators only. No device restore or control.</p>
      <label>Approved operation ID <input id="handoff-op" autocomplete="off"></label>
      <label>Events after cursor <input id="handoff-after" type="number" min="0" value="0"></label>
      <label>Role credential for one action
        <input id="handoff-key" type="password" autocomplete="off">
      </label>
      <div class="row">
        <button data-action="events">Resume events · view</button>
        <button data-action="dry_run">Dry run · fork</button>
        <button data-action="fork">Queue fork · fork</button>
        <button data-action="cancel">Cancel fork · control</button>
        <button data-action="cleanup">Queue cleanup · control</button>
      </div>
      <pre id="handoff-result" role="status"></pre>
    </section>
"""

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
    <!-- handoff -->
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
  let pollTimer = null;

  function setBadge(el, text, kind) {
    el.textContent = text;
    el.className = "badge" + (kind ? " " + kind : "");
  }

  function addMetric(container, label, value) {
    const box = document.createElement("div");
    box.className = "metric";
    const l = document.createElement("div");
    l.className = "label";
    l.textContent = label;
    const v = document.createElement("div");
    v.className = "value";
    v.textContent = value;
    box.appendChild(l);
    box.appendChild(v);
    container.appendChild(box);
  }

  async function apiFetch(path, opts, isCurrent = () => true) {
    const headers = Object.assign(
      { "X-Simbox-Request": "1" },
      (opts && opts.headers) || {}
    );
    const resp = await fetch(
      path,
      Object.assign({}, opts, { headers, credentials: "same-origin" })
    );
    const data = await resp.json().catch(() => ({
      ok: false,
      error: "HTTP " + resp.status,
    }));
    if (resp.status === 401) {
      if (isCurrent()) showAuth();
      throw new Error(data.error || "Authentication required");
    }
    if (!resp.ok || data.ok === false) {
      const error = new Error(data.error || ("Request failed (HTTP " + resp.status + ")"));
      if ((resp.status === 400 || resp.status === 403) &&
          data.ok === false && data.type === "MeshOperationError") {
        error.brokerCode = data.code;
      }
      throw error;
    }
    return data;
  }

  const handoff = $("handoff");
  let handoffId = 0;
  if (handoff) {
    const key = $("handoff-key"), output = $("handoff-result"), after = $("handoff-after");
    // Only definite refusals have a message. Never render raw error details.
    const refusals = new Map([
      ["grant_revoked", "Access revoked or expired."],
      ["permission_denied", "Permission denied. Check the role credential."],
      ["unknown_run", "Unknown operation."],
      ["invalid_cursor", "Invalid cursor. Resume events from zero."],
      ["still_active", "Fork still active. Check events before cleanup."],
      ["unavailable_seed", "The approved seed is unavailable."],
      ["broker_restarting", "The broker is restarting."],
      ["request_mismatch", "The request differs from the approved operation."],
      ["project_mismatch", "The project differs from the approved operation."],
      ["target_mismatch", "The target differs from the approved operation."],
      ["digest_mismatch", "The approved digest does not match."],
      ["invalid_request", "Invalid request. Check the approved operation ID."]
    ]);
    const describe = state => ["queued", "dispatched"].includes(state)
      ? "pending (" + state + ")"
      : state === "uncertain" ? "uncertain — inspect before retry" : state;
    handoff.addEventListener("click", async event => {
      const action = event.target.dataset.action;
      if (!action) return;
      const id = ++handoffId;
      const payload = {action, op_id: $("handoff-op").value.trim(), credential: key.value.trim()};
      key.value = "";
      if (action === "events") payload.after = after.valueAsNumber;
      const controls = handoff.querySelectorAll("button,input");
      controls.forEach(el => el.disabled = true);
      output.textContent = "Waiting for broker…";
      try {
        const {result} = await apiFetch("/api/mesh/handoff", {
          method: "POST", redirect: "error", headers: {"Content-Type": "application/json"},
          body: JSON.stringify(payload)
        }, () => id === handoffId);
        if (id !== handoffId) return;
        output.textContent = [
          result.request.op_id + " · " +
            result.request.project_id + " / " + result.request.target_id,
          "Fork: " + describe(result.state), "Cleanup: " + describe(result.cleanup),
          "Cursor: " + result.cursor + (result.gap ? " — history gap, using current snapshot" : ""),
          ...result.events.map(e => e.cursor + " " + e.phase + " " + e.state)
        ].join("\\n");
        after.value = result.cursor;
      } catch (error) {
        if (id !== handoffId) return;
        const reason = refusals.get(error?.brokerCode);
        output.textContent = reason ? "Refused. " + reason
          : "Unconfirmed. Check access and resume events.";
      } finally {
        if (id === handoffId) controls.forEach(el => el.disabled = false);
      }
    });
  }

  let workerTimer, expiry, refreshId = 0, generation = 0, viewing = false;
  let lastFrameEtag = null, frameObjectUrl = null;
  let pairingId = 0, controlId = 0;
  const device = $("remote-device"), screen = $("remote-screen");
  for (const option of $("dev-preset").options) $("remote-preset").add(option.cloneNode(true));
  const workerPost = (path, data = {}) => apiFetch("/api/worker/" + path, {
    method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(data)
  });

  function hideCode() {
    clearTimeout(expiry);
    $("worker-secret").textContent = "";
    $("worker-pair").classList.add("hidden");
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
    screen.classList.add("hidden");
    $("remote-view").textContent = "Live view";
    $("view-status").textContent = "";
  }

  function selectDevice() {
    controlId++;
    stopView();
    $("remote-feedback").textContent = "";
    for (const id of ["remote-name","remote-preset"])
      $(id).classList.toggle("hidden",!!device.value);
    for (const op of ["view","home","freeze","thaw"]) $("remote-"+op).disabled = !device.value;
  }
  device.onchange = selectDevice;

  async function refreshWorker() {
    const requestId = ++refreshId;
    clearTimeout(workerTimer);
    if ($("dashboard").classList.contains("hidden")) return;
    try {
      const state = await apiFetch("/api/worker/status");
      if (requestId !== refreshId) return;
      if ($("dashboard").classList.contains("hidden")) return;
      const report = state.report || {};
      const local = ["127.0.0.1","[::1]"].includes(location.hostname);
      const allowed = state.enabled && (local || location.protocol === "https:");
      $("worker-code").classList.toggle("hidden",state.paired || !allowed);
      $("worker-revoke").classList.toggle("hidden",!state.paired &&
        !$("worker-code").disabled && !$("worker-secret").textContent);
      if (state.paired) hideCode();
      const label = state.online ? "Online" : state.paired ? "Offline" : "Not paired";
      setBadge($("worker-state"),label,state.online ? "ok" : "warn");
      $("worker-controls").classList.toggle("hidden",!state.online);
      const help = $("worker-help");
      if (!state.online) {
        stopView();
        help.textContent = state.paired
          ? "Run simbox serve worker again on the paired host. It reconnects automatically."
          : !state.enabled ? "Enable console authentication to pair a worker."
          : !allowed ? "Open this console over HTTPS or via 127.0.0.1 to pair."
          : "Run simulators on your own compatible Linux host. " +
            "Set up x86sim and your licensed assets there first. " +
            "Anyone signed in here can view and control its devices.";
      } else {
        const hints = {
          ready:"Select a device or create one. Open Live view after boot, then click to tap.",
          busy:"Worker task in progress.",
          unavailable:"Use a host with working Darling namespaces.",
          "install-engine":"Install x86sim on the worker.",
          "setup-required":"Finish runtime and Xcode setup on the worker.",
          "boot-blocked":"Run simbox native status on the worker to check boot requirements.",
          "check-failed":"Check simbox native status on the worker."
        };
        help.textContent = (hints[report.simulator] || "Checking simulator…") +
          (report.job ? " Last task: " + report.job +
            (report.job === "failed" ? ". Check worker logs." : "") : "");
        $("remote-boot").disabled = report.simulator !== "ready";
        const devices = Array.isArray(report.devices) ? report.devices : [];
        const signature = JSON.stringify(devices);
        if (device.dataset.list !== signature) {
          const old = device.value;
          device.replaceChildren(...devices.map(d => new Option(d.name + " · " + d.state,d.name)),
                                 new Option("New device",""));
          if (device.dataset.list && [...device.options].some(o => o.value === old))
            device.value = old;
          if (!device.dataset.list || old !== device.value) selectDevice();
          device.dataset.list = signature;
        }
      }
      if (state.enabled) workerTimer = setTimeout(refreshWorker,2000);
    } catch (err) {
      if (requestId !== refreshId) return;
      stopView();
      setBadge($("worker-state"),"Connection lost","warn");
      $("worker-controls").classList.add("hidden");
      workerTimer = setTimeout(refreshWorker,3000);
    }
  }
  $("worker-code").onclick = async () => {
    const id = ++pairingId;
    $("worker-code").disabled = true;
    hideCode();
    try {
      $("worker-error").textContent = "";
      const data = await workerPost("code");
      if (id !== pairingId) return;
      if ($("dashboard").classList.contains("hidden")) return;
      hideCode();
      $("worker-command").textContent = "simbox serve worker --pair " + location.origin;
      $("worker-secret").textContent = data.code;
      $("worker-pair").classList.remove("hidden");
      $("worker-revoke").classList.remove("hidden");
      expiry = setTimeout(hideCode,300000);
    } catch (err) {
      if (id === pairingId) $("worker-error").textContent = err.message;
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
      $("worker-error").textContent = "";
      delete device.dataset.list;
      refreshWorker();
    } catch (err) { $("worker-error").textContent = err.message; }
    finally {
      $("worker-code").disabled = false;
      $("worker-revoke").disabled = false;
    }
  };
  const targetName = () => device.value || $("remote-name").value.trim();
  $("remote-name").oninput = () => {
    controlId++;
    $("remote-feedback").textContent = "";
  };
  async function control(op, extra = {}) {
    const id = ++controlId, name = targetName();
    const ownsFeedback = () => id === controlId && name === targetName();
    try {
      $("remote-feedback").textContent = "Sending…";
      await workerPost("action",{op,name,...extra});
      if (!ownsFeedback()) return;
      $("remote-feedback").textContent = op === "boot"
        ? "Boot requested. Check device state." : "Sent";
    } catch (err) {
      if (ownsFeedback()) $("remote-feedback").textContent = err.message;
    }
  }
  $("remote-boot").onclick = () => control("boot",{preset:$("remote-preset").value});
  for (const op of ["home","freeze","thaw"]) $("remote-"+op).onclick = () => control(op);
  screen.onclick = e => {
    const rect = screen.getBoundingClientRect();
    control("tap",{x:Math.floor(e.offsetX*screen.naturalWidth/rect.width),
                   y:Math.floor(e.offsetY*screen.naturalHeight/rect.height)});
  };
  $("remote-view").onclick = async () => {
    if (viewing) return stopView();
    const name = device.value;
    if (!name) return;
    lastFrameEtag = null;
    if (frameObjectUrl) {
      URL.revokeObjectURL(frameObjectUrl);
      frameObjectUrl = null;
    }
    viewing = true;
    const current = ++generation;
    $("remote-view").textContent = "Stop view";
    $("view-status").textContent = "Waiting for first frame…";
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
          const nextEtag = response.headers.get("ETag");
          if (nextEtag) lastFrameEtag = nextEtag;
          if (!screen.classList.contains("hidden")) {
            $("view-status").textContent = "Live snapshots · Click the screen to tap";
          }
        } else if (response.status === 401) {
          const errData = await response.json().catch(() => ({}));
          showAuth(errData.error || "Authentication required");
          return;
        } else if (!response.ok) {
          const errData = await response.json().catch(() => ({}));
          throw new Error(errData.error || ("Request failed (HTTP " + response.status + ")"));
        } else {
          const blob = await response.blob();
          if (current !== generation) return;
          const nextUrl = URL.createObjectURL(blob);
          const prevUrl = frameObjectUrl;
          frameObjectUrl = nextUrl;
          lastFrameEtag = response.headers.get("ETag");
          screen.src = nextUrl;
          screen.classList.remove("hidden");
          if (prevUrl) URL.revokeObjectURL(prevUrl);
          $("view-status").textContent = "Live snapshots · Click the screen to tap";
        }
      } catch (err) {
        if (current !== generation) return;
        stopView();
        $("view-status").textContent = err.message;
        return;
      }
      await new Promise(resolve => setTimeout(resolve, 350));
    }
  };

  function showAuth(msg) {
    pairingId++;
    controlId++;
    $("worker-code").disabled = false;
    refreshId++;
    clearTimeout(workerTimer);
    hideCode();
    stopView();
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    const simFrame = $("sim-frame");
    if (simFrame) {
      simFrame.removeAttribute("src");
    }
    $("auth-card").classList.remove("hidden");
    if (handoff) {
      handoffId++;
      handoff.querySelectorAll("button,input").forEach(el => el.disabled = false);
      $("handoff-op").value = "";
      $("handoff-after").value = "0";
      $("handoff-key").value = "";
      $("handoff-result").textContent = "";
    }
    $("dashboard").classList.add("hidden");
    $("btn-logout").classList.add("hidden");
    setBadge($("hdr-mode"), "Locked", "warn");
    if (msg) {
      $("auth-error").textContent = msg;
      $("auth-error").classList.remove("hidden");
    } else {
      $("auth-error").classList.add("hidden");
    }
  }

  let deviceDefaultsApplied = false;
  function renderStatus(data) {
    if (!deviceDefaultsApplied && data.config) {
      const preset = $("dev-preset");
      const configured = data.config.default_preset;
      if (configured && !Array.from(preset.options).some(o => o.value === configured)) {
        preset.add(new Option(configured, configured));
      }
      if (configured) preset.value = configured;
      $("dev-name").value = data.config.default_device || "";
      deviceDefaultsApplied = true;
    }
    $("auth-card").classList.add("hidden");
    $("dashboard").classList.remove("hidden");
    if (data.config && data.config.auth_enabled) {
      $("btn-logout").classList.remove("hidden");
    }

    const caps = data.capabilities || {};
    const onb = data.onboarding || {};
    const modeKind = caps.mode === "dev-only" ? "warn" : "ok";
    const hdrLabel = (caps.platform_hint || "linux") + " - " + (caps.mode || "unknown");
    setBadge($("hdr-mode"), hdrLabel, modeKind);

    const grid = $("cap-grid");
    grid.replaceChildren();
    addMetric(
      grid,
      "Platform / Arch",
      (caps.platform_hint || "?") + " (" + (caps.arch || "?") + ")"
    );
    addMetric(grid, "Mode", caps.mode || "unknown");
    addMetric(
      grid,
      "Darling Namespaces",
      caps.userns_available ? "Available" : "Blocked"
    );
    addMetric(grid, "KVM device", caps.kvm_available ? "Accessible" : "Unavailable");
    addMetric(grid, "GPU hint", caps.gpu_vendor || "cpu");
    const memText = caps.mem_total_mb != null
      ? (caps.mem_available_mb ?? "?") + " / " + caps.mem_total_mb + " MiB free"
      : "Unknown";
    addMetric(grid, "Memory", memText);
    const diskText = caps.disk_free_gb != null ? caps.disk_free_gb + " GiB" : "Unknown";
    addMetric(grid, "Disk Free", diskText);

    const modeNotice = $("mode-notice");
    modeNotice.textContent = caps.mode_reason || "";
    modeNotice.className = "notice" + (caps.mode === "dev-only" ? " warn" : "");

    const warnBox = $("warnings-box");
    warnBox.replaceChildren();
    for (const w of (caps.warnings || [])) {
      const p = document.createElement("div");
      p.className = "notice warn";
      p.textContent = w;
      warnBox.appendChild(p);
    }

    setBadge(
      $("st-engine"),
      onb.engine_installed ? "1. Engine Ready" : "1. Engine Missing",
      onb.engine_installed ? "ok" : "warn"
    );
    setBadge(
      $("st-runtime"),
      onb.runtimes_ready ? "2. Runtimes Ready" : "2. No Runtime Yet",
      onb.runtimes_ready ? "ok" : "warn"
    );
    setBadge(
      $("st-xcode"),
      onb.xcode_parts_ready ? "3. Xcode Parts Ready" : "3. BYO Xcode Parts Needed",
      onb.xcode_parts_ready ? "ok" : "warn"
    );

    const explanations = {
      "unavailable": "Local simulators are unavailable here. You can still try developer setup.",
      "busy": "Setup is in progress.",
      "install-engine": "Install the engine to check simulator requirements.",
      "check-failed": "Simulator check failed. " + (onb.readiness_error || ""),
      "setup-required": "Finish simulator setup. " + (onb.missing_assets || []).join(", "),
      "boot-blocked": "Boot checks have not passed. " + (onb.boot_blockers || []).join(", "),
      "ready": "Simulator checks passed. Choose a device to boot.",
    };
    $("sim-status").textContent = explanations[data.simulator] || "Simulator status unknown";
    $("feedback").textContent = JSON.stringify(data.feedback_report, null, 2);
    const devices = onb.devices || [];
    $("devices-json").textContent = JSON.stringify(devices, null, 2);

    const simWrap = $("sim-view-wrap");
    const simFrame = $("sim-frame");
    if (onb.upstream_running) {
      simWrap.classList.remove("hidden");
      if (!simFrame.getAttribute("src")) {
        simFrame.setAttribute("src", "/sim/");
      }
    } else {
      simWrap.classList.add("hidden");
    }

    const job = data.active_job || data.last_job;
    const jobCard = $("job-card");
    if (job) {
      jobCard.classList.remove("hidden");
      let jKind = "warn";
      if (job.status === "succeeded") jKind = "ok";
      else if (job.status === "failed") jKind = "err";
      setBadge($("job-status"), job.kind + ": " + job.status, jKind);
      $("job-msg").textContent = job.message || "";
      if (job.error) {
        $("job-error").textContent =
          job.error + (job.hint ? " -- " + job.hint : "");
        $("job-error").classList.remove("hidden");
      } else {
        $("job-error").classList.add("hidden");
      }
    } else {
      jobCard.classList.add("hidden");
    }

    const busy = Boolean(data.active_job || data.upload_in_progress);
    $("btn-install-engine").disabled = busy;
    const noSimulator = caps.mode === "dev-only";
    $("btn-setup-dev").disabled = busy || !onb.engine_installed;
    for (const id of ["btn-fetch-runtime", "btn-upload-xcode", "btn-fetch-xcode-url"]) {
      $(id).disabled = busy || noSimulator || !onb.engine_installed;
    }
    $("btn-boot").disabled = busy || noSimulator || data.simulator !== "ready";
    for (const id of ["btn-freeze", "btn-thaw"]) {
      $(id).disabled = busy || noSimulator || !devices.length;
    }

    if (busy && !pollTimer) {
      pollTimer = setInterval(() => { loadStatus().catch(() => {}); }, 2500);
    } else if (!busy && pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  $("download-report").addEventListener("click", () => {
    const link = document.createElement("a");
    const blob = new Blob([$("feedback").textContent], {type: "application/json"});
    link.href = URL.createObjectURL(blob);
    link.download = "simbox-deployment.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  });

  async function loadStatus() {
    const data = await apiFetch("/api/status", { method: "GET" });
    renderStatus(data);
    refreshWorker();
  }

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const token = $("token-input").value;
      await apiFetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      $("token-input").value = "";
      await loadStatus();
    } catch (err) {
      showAuth(err.message);
    }
  });

  $("btn-logout").addEventListener("click", async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch (_err) {}
    showAuth();
  });

  async function runAction(path, body) {
    $("upload-status").textContent = "";
    try {
      await apiFetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body || {}),
      });
      await loadStatus();
    } catch (err) {
      $("upload-status").textContent = "Error: " + err.message;
    }
  }

  $("btn-install-engine").addEventListener("click", () => {
    runAction("/api/actions/install-engine", {});
  });
  $("btn-setup-dev").addEventListener("click", () => {
    runAction("/api/actions/setup-dev", { mode: "no-xcode" });
  });
  $("btn-fetch-runtime").addEventListener("click", () => {
    runAction("/api/actions/fetch-runtime", { build_id: $("runtime-select").value });
  });
  $("btn-fetch-xcode-url").addEventListener("click", () => {
    runAction("/api/actions/setup-xcode-url", { url: $("xcode-url").value.trim() });
  });
  $("btn-boot").addEventListener("click", () => {
    runAction("/api/actions/boot-device", {
      name: $("dev-name").value.trim(),
      preset: $("dev-preset").value,
    });
  });
  $("btn-freeze").addEventListener("click", () => {
    runAction("/api/actions/freeze-device", { name: $("dev-name").value.trim() });
  });
  $("btn-thaw").addEventListener("click", () => {
    runAction("/api/actions/thaw-device", { name: $("dev-name").value.trim() });
  });
  $("btn-refresh").addEventListener("click", () => {
    loadStatus().catch(() => {});
  });

  $("btn-upload-xcode").addEventListener("click", async () => {
    const input = $("xcode-file");
    const file = input.files && input.files[0];
    if (!file) {
      $("upload-status").textContent =
        "Select XcodeSystemResources.pkg or Xcode.xip first.";
      return;
    }
    const sizeMb = Math.round(file.size / (1024 * 1024));
    $("upload-status").textContent = "Uploading " + file.name + " (" + sizeMb + " MiB)...";
    try {
      await apiFetch("/api/actions/upload-xcode", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Simbox-Filename": encodeURIComponent(file.name),
        },
        body: file,
      });
      $("upload-status").textContent = "Uploaded. Extracting Apple simulator parts...";
      await loadStatus();
    } catch (err) {
      $("upload-status").textContent = "Upload failed: " + err.message;
    }
  });

  loadStatus().catch((err) => {
    if ($("auth-card").classList.contains("hidden")) showAuth(err.message);
  });
})();
</script>
</body>
</html>
"""
