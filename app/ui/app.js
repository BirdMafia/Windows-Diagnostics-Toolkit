// PC Health dashboard. Talks to the Rust side through Tauri commands.
"use strict";

const tauri = window.__TAURI__;
const invoke = tauri ? tauri.core.invoke : mockInvoke;
const listen = tauri ? tauri.event.listen : () => {};

const state = { view: null, history: [], settings: null, demo: false, running: false };
const $ = (id) => document.getElementById(id);

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c != null) node.append(c);
  return node;
}

const SEV_LABEL = { critical: "Critical", warning: "Warning", info: "Tip" };
const CHECK_TITLES = {
  system: "System", cpu: "Processor", memory: "Memory", disks: "Storage", updates: "Updates",
  drivers: "Drivers", security: "Security", services: "Background services",
  events: "Errors and crashes", battery: "Battery", startup: "Startup apps", network: "Network",
};
const OVERALL_LABEL = { healthy: "Healthy", needs_attention: "Needs attention", critical: "Critical" };
const OVERALL_COLOR = { healthy: "var(--ok)", needs_attention: "var(--warn)", critical: "var(--crit)" };

function timeAgo(iso) {
  if (!iso) return "";
  const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours} h ago`;
  return new Date(iso).toLocaleDateString();
}

function ringSvg(score, overall) {
  const r = 50, c = 2 * Math.PI * r, filled = (c * score) / 100;
  const wrap = el("div", { class: "ring" });
  wrap.innerHTML = `<svg width="116" height="116" viewBox="0 0 116 116" aria-hidden="true">
    <circle cx="58" cy="58" r="${r}" fill="none" stroke="var(--line)" stroke-width="10"/>
    <circle cx="58" cy="58" r="${r}" fill="none" stroke="${OVERALL_COLOR[overall]}" stroke-width="10"
      stroke-linecap="round" stroke-dasharray="${filled.toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 58 58)"/></svg>`;
  wrap.append(el("span", {}, String(score)));
  return wrap;
}

function renderOverview() {
  const v = state.view;
  $("empty").hidden = !!v;
  $("summary").hidden = !v;
  $("findings-heading").hidden = !v;
  $("demo-badge").hidden = !state.demo;
  $("findings").replaceChildren();
  $("incomplete").hidden = true;
  if (!v) return;
  const r = v.report, a = r.assessment;
  $("ring").replaceWith(Object.assign(ringSvg(a.score, a.overall), { id: "ring" }));
  $("overall").textContent = OVERALL_LABEL[a.overall];
  $("checked-at").textContent = state.demo
    ? "Example data, nothing was read from this computer"
    : `Checked ${timeAgo(r.generated_utc)} on ${r.platform === "macos" ? "macOS" : r.platform[0].toUpperCase() + r.platform.slice(1)}`;
  $("count-critical").textContent = a.counts.critical;
  $("count-warning").textContent = a.counts.warning;
  $("count-info").textContent = a.counts.info;
  if (!a.complete) {
    const names = a.incomplete_checks.map((c) => CHECK_TITLES[c] || c).join(", ");
    $("incomplete").hidden = false;
    $("incomplete").textContent = `Some checks could not run: ${names}. Their results are unknown, not healthy.`;
  }
  if (a.findings.length === 0) {
    $("findings").append(el("div", { class: "card" }, "Nothing needs attention. Nice."));
  }
  for (const f of a.findings) {
    $("findings").append(
      el("article", { class: `card finding ${f.severity}` },
        el("div", { class: "sev" }, `${SEV_LABEL[f.severity]} · ${CHECK_TITLES[f.check] || f.check}`),
        el("h3", {}, f.title),
        f.detail ? el("p", { class: "muted" }, f.detail) : null,
        el("p", { class: "fix" }, `What to do: ${f.fix}`)));
  }
}

function renderChecks() {
  const body = $("checks-body");
  body.replaceChildren();
  $("drivers-card").replaceChildren();
  if (!state.view) {
    body.append(el("tr", {}, el("td", { colspan: "3", class: "muted" }, "Run a check to see results.")));
    return;
  }
  for (const row of state.view.rows) {
    body.append(el("tr", {}, el("td", {}, row.title), el("td", { class: `st ${row.status}` }, row.status), el("td", {}, row.summary)));
  }
  const d = state.view.report.checks.drivers;
  if (d.status === "ok") {
    const card = el("div", { class: "card" }, el("h3", {}, "Drivers"));
    const items = [];
    for (const p of d.data.problem_devices) items.push(`${p.name}: ${p.problem}`);
    for (const u of d.data.updates_available || []) items.push(`Update available: ${u.title}`);
    for (const g of d.data.graphics) items.push(`${g.name}, driver ${g.version || "unknown"}${g.age_days != null ? `, ${Math.round(g.age_days / 30)} months old` : ""}`);
    if (d.data.updates_available == null) items.push(`Couldn't reach ${d.data.source} to look for driver updates.`);
    if (items.length === 0) items.push("All devices have working drivers and no updates are waiting.");
    card.append(el("ul", { class: "list" }, ...items.map((t) => el("li", {}, t))));
    $("drivers-card").append(card);
  }
}

function lineChart(series, { yMax, yLabel }) {
  const W = 880, H = 180, L = 40, B = 22, T = 10;
  const points = series.flatMap((s) => s.points);
  if (points.length < 2) return '<p class="muted">The chart appears after a few checks.</p>';
  const xs = points.map((p) => p.t);
  const x0 = Math.min(...xs), x1 = Math.max(...xs) || x0 + 1;
  const max = yMax ?? Math.max(...points.map((p) => p.v)) * 1.1;
  const x = (t) => L + ((t - x0) / (x1 - x0 || 1)) * (W - L - 10);
  const y = (v) => T + (1 - v / (max || 1)) * (H - T - B);
  const colors = ["var(--accent)", "var(--info)", "var(--warn)", "var(--crit)"];
  let svg = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${yLabel}">`;
  svg += `<line class="axis" x1="${L}" y1="${y(0)}" x2="${W - 10}" y2="${y(0)}"/>`;
  svg += `<text x="4" y="${y(max) + 10}">${Math.round(max)}</text><text x="4" y="${y(0)}">0</text>`;
  svg += `<text x="${L}" y="${H - 4}">${new Date(x0).toLocaleDateString()}</text>`;
  svg += `<text x="${W - 90}" y="${H - 4}">${new Date(x1).toLocaleDateString()}</text>`;
  series.forEach((s, i) => {
    const d = s.points.map((p, j) => `${j ? "L" : "M"}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`).join(" ");
    svg += `<path d="${d}" fill="none" stroke="${colors[i % colors.length]}" stroke-width="2.5"/>`;
    const last = s.points[s.points.length - 1];
    if (last) svg += `<text x="${Math.min(x(last.t) + 4, W - 80)}" y="${y(last.v) - 6}">${escapeXml(s.name)}</text>`;
  });
  return svg + "</svg>";
}

function escapeXml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function renderHistory() {
  const h = state.history;
  const t = (e) => new Date(e.generated_utc).getTime();
  $("score-chart").innerHTML = lineChart([{ name: "Score", points: h.map((e) => ({ t: t(e), v: e.score })) }], { yMax: 100, yLabel: "Health score over time" });
  const mounts = [...new Set(h.flatMap((e) => e.disks.map((d) => d.mount_point)))].slice(0, 4);
  const series = mounts.map((m) => ({
    name: m,
    points: h.flatMap((e) => e.disks.filter((d) => d.mount_point === m).map((d) => ({ t: t(e), v: d.free_gb }))),
  }));
  $("disk-chart").innerHTML = lineChart(series, { yLabel: "Free space in GB over time" });
  const fc = state.view ? state.view.report.forecasts : [];
  $("forecasts").textContent = fc.length
    ? fc.map((f) => `${f.mount_point} is losing about ${f.gb_per_day} GB a day and could be full in about ${Math.round(f.days_to_full)} days.`).join(" ")
    : "No drive is filling up quickly.";
}

function renderSettings() {
  const form = $("settings"), s = state.settings;
  if (!s) return;
  form.schedule.value = s.schedule;
  for (const k of ["notify", "launch_at_login", "check_updates", "details"]) form[k].checked = !!s[k];
}

function renderStatus() {
  $("run-btn").disabled = state.running;
  $("run-btn").textContent = state.running ? "Checking…" : "Run check";
  $("status-line").textContent = state.running ? "Update lookups can take a minute" : "";
}

function renderAll() {
  renderOverview();
  renderChecks();
  renderHistory();
  renderSettings();
  renderStatus();
  renderDrivers();
}

async function refresh() {
  const s = await invoke("get_state");
  state.settings = s.settings;
  if (!state.demo) state.history = s.history;
  state.running = s.running;
  if (!state.demo) state.view = s.latest;
  renderAll();
}

async function runCheck() {
  state.running = true;
  state.demo = false;
  renderStatus();
  try {
    state.view = await invoke("run_check");
  } catch (e) {
    $("status-line").textContent = String(e);
  }
  state.running = false;
  await refresh();
}

async function showDemo() {
  state.demo = true;
  const demo = await invoke("load_demo");
  state.view = demo;
  state.history = demo.history;
  renderAll();
}

function showView(name) {
  if (name === "drivers" && drv.view && !drv.view.scan && !drv.busy) {
    driverAction("Scanning devices and asking for updates…", () => invoke("scan_drivers", { lookup: true }));
  }
  for (const t of document.querySelectorAll(".tab")) t.classList.toggle("active", t.dataset.view === name);
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== `view-${name}`;
}

document.addEventListener("click", (e) => {
  const tab = e.target.closest(".tab");
  if (tab) showView(tab.dataset.view);
  const action = e.target.closest("[data-action]");
  if (action?.dataset.action === "run") runCheck();
  if (action?.dataset.action === "demo") showDemo();
});
$("run-btn").addEventListener("click", runCheck);
$("export-btn").addEventListener("click", async () => {
  try {
    await invoke("export_report", { demoMode: state.demo });
  } catch (e) {
    $("status-line").textContent = String(e);
  }
});
$("settings").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const settings = {
    schedule: f.schedule.value,
    notify: f.notify.checked,
    launch_at_login: f.launch_at_login.checked,
    check_updates: f.check_updates.checked,
    details: f.details.checked,
    auto_drivers: state.settings?.auto_drivers ?? true,
  };
  try {
    await invoke("save_settings", { settings });
    state.settings = settings;
    $("settings-saved").hidden = false;
    setTimeout(() => ($("settings-saved").hidden = true), 2000);
  } catch (err) {
    $("status-line").textContent = String(err);
  }
});

listen("check-started", () => { state.running = true; renderStatus(); });
listen("check-finished", () => { state.running = false; state.demo = false; refresh(); });
setInterval(() => { if (state.view && !state.demo) renderOverview(); }, 60000);

refresh();

// ---- Drivers ----
const drv = { view: null, busy: "" };
const OUTCOME = { installed: "Installed", would_install: "Ready", skipped: "Skipped", failed: "Failed", rolled_back: "Undone automatically" };

function item(left, right) {
  return el("div", { class: "item" }, left, right);
}

function renderDrivers() {
  const v = drv.view;
  if (!v) return;
  const scan = v.scan;
  const c = scan?.computer || {};
  $("drv-computer").textContent = [c.manufacturer, c.model].filter(Boolean).join(" ") || "Drivers";
  $("drv-scanned").textContent = scan ? `Scanned ${timeAgo(scan.generated_utc)} · updates from ${scan.source}` : "Not scanned yet";
  const devices = scan?.devices || [];
  const attention = devices.filter((d) => d.status && d.status !== "ok");
  const updates = scan?.updates;
  $("drv-total").textContent = scan ? devices.length : "–";
  $("drv-attention").textContent = scan ? attention.length : "–";
  $("drv-updates").textContent = updates ? updates.length : "–";
  $("drv-setup").hidden = v.helper !== "setup_needed";
  const mt = scan?.maker_tool;
  const maker = { dell: "Dell", lenovo: "Lenovo", hp: "HP" }[mt?.maker] || "";
  $("drv-maker").hidden = !mt || (mt.installed && !mt.paused_until_utc);
  $("drv-maker-btn").hidden = !mt || mt.installed;
  if (mt && mt.paused_until_utc) {
    $("drv-maker-text").textContent = `${mt.tool} updates are paused until ${new Date(mt.paused_until_utc).toLocaleDateString()} because one caused a problem. Windows Update drivers still install.`;
  } else if (mt && !mt.installed) {
    $("drv-maker-text").textContent = `Install ${mt.tool}, ${maker}'s free update tool, and PC Health will also keep ${maker}'s BIOS, chipset and laptop drivers up to date. Windows Update often lags on these.`;
  }
  const busy = drv.busy || (v.running ? "Installing driver updates…" : "");
  $("drv-status").textContent = busy;
  $("drv-scan").disabled = !!busy;
  $("drv-update").disabled = !!busy || v.platform === "macOS";
  $("drv-auto").checked = !!state.settings?.auto_drivers;
  $("drv-firmware").checked = !!v.policy?.include_firmware;
  $("drv-graphics").checked = v.policy?.newest_graphics !== false;
  $("drv-graphics").disabled = v.platform !== "Windows";
  $("drv-auto").disabled = v.platform !== "Windows";
  $("drv-firmware").disabled = v.platform !== "Windows";

  const ul = $("drv-update-list");
  ul.replaceChildren();
  if (!updates) ul.append(el("div", { class: "muted" }, scan?.updates_note || "Click Scan to look for driver updates."));
  else if (updates.length === 0) ul.append(el("div", {}, "Everything is up to date."));
  else for (const u of updates) {
    ul.append(item(el("span", {}, u.title, u.provider ? el("span", { class: "muted" }, ` · ${u.provider}`) : null),
      el("span", { class: `tag ${u.kind}` }, u.kind === "firmware" ? "BIOS / firmware" : (u.device_class || "Driver"))));
  }

  const al = $("drv-attention-list");
  al.replaceChildren();
  if (!scan) al.append(el("div", { class: "muted" }, "Click Scan to check every device."));
  else if (attention.length === 0) al.append(el("div", {}, "Every device has a working driver."));
  else for (const d of attention) al.append(item(el("span", {}, d.name), el("span", { class: "tag failed" }, d.problem || d.status)));

  const all = $("drv-all");
  all.replaceChildren();
  $("drv-all-summary").textContent = `All devices (${devices.length})`;
  for (const d of devices) {
    all.append(el("tr", {}, el("td", {}, d.name), el("td", {}, d.class || ""), el("td", {}, d.driver_version || "—"),
      el("td", {}, d.driver_date_utc ? new Date(d.driver_date_utc).toLocaleDateString() : ""), el("td", {}, d.driver_provider || "")));
  }

  const res = $("drv-result");
  res.replaceChildren();
  const r = v.last_run;
  if (r) {
    const card = el("div", { class: "card" }, el("h3", {}, `Last update ${timeAgo(r.finished_utc)}: ${summaryOf(r)}`));
    for (const n of r.notes || []) card.append(el("div", { class: "muted small" }, n));
    for (const i of r.items.filter((i) => i.outcome !== "skipped" || i.update.kind === "firmware")) {
      card.append(item(el("span", {}, i.update.title, i.detail ? el("div", { class: "muted small" }, i.detail) : null),
        el("span", { class: `tag ${i.outcome}` }, OUTCOME[i.outcome] || i.outcome)));
    }
    res.append(card);
  }

  const h = $("drv-history");
  h.replaceChildren();
  const installed = [...v.history].reverse();
  if (installed.length === 0) h.append(el("div", { class: "muted" }, "Nothing yet."));
  for (const e of installed.slice(0, 30)) {
    const undo = e.new_inf && !e.undone && v.platform === "Windows"
      ? Object.assign(el("button", { "data-undo": e.new_inf }, "Undo"), {})
      : el("span", { class: "tag" }, e.undone ? "Undone" : new Date(e.installed_utc).toLocaleDateString());
    h.append(item(el("span", {}, e.title, el("div", { class: "muted small" }, `Installed ${new Date(e.installed_utc).toLocaleString()}${e.previous_version ? ` · replaced ${e.previous_version}` : ""}`)), undo));
  }
}

function summaryOf(r) {
  if (r.error) return `didn't run: ${r.error}`;
  const n = (o) => r.items.filter((i) => i.outcome === o).length;
  const parts = [];
  if (n("installed")) parts.push(`${n("installed")} installed`);
  if (n("rolled_back")) parts.push(`${n("rolled_back")} undone automatically`);
  if (n("failed")) parts.push(`${n("failed")} failed`);
  return parts.length ? parts.join(", ") + (r.reboot_required ? ". Restart when convenient." : ".") : "nothing to install.";
}

async function refreshDrivers() {
  try {
    drv.view = await invoke("drivers_state");
    renderDrivers();
  } catch (e) { /* the browser preview has no driver commands */ }
}

async function driverAction(label, fn) {
  drv.busy = label;
  renderDrivers();
  try { await fn(); } catch (e) {
    drv.busy = "";
    await refreshDrivers();
    $("drv-status").textContent = String(e) === "setup_needed" ? "Finish the one-time setup above first." : String(e);
    return;
  }
  drv.busy = "";
  await refreshDrivers();
}

$("drv-scan").addEventListener("click", () => driverAction("Scanning devices and asking for updates…", () => invoke("scan_drivers", { lookup: true })));
$("drv-update").addEventListener("click", () => driverAction("Installing driver updates. This can take a while; you can keep working.", () => invoke("update_drivers")));
$("drv-maker-btn").addEventListener("click", () => {
  const m = drv.view?.scan?.maker_tool?.maker;
  if (m) invoke("open_maker_tool_page", { maker: m }).catch(() => {});
});
$("drv-setup-btn").addEventListener("click", () => driverAction("Waiting for permission…", () => invoke("setup_driver_helper")));
$("drv-graphics").addEventListener("change", (e) => driverAction("Waiting for permission…", () => invoke("set_graphics_policy", { enabled: e.target.checked })));
$("drv-firmware").addEventListener("change", (e) => driverAction("Waiting for permission…", () => invoke("set_firmware_policy", { enabled: e.target.checked })));
$("drv-auto").addEventListener("change", async (e) => {
  const settings = { ...state.settings, auto_drivers: e.target.checked };
  await invoke("save_settings", { settings });
  state.settings = settings;
});
$("drv-history").addEventListener("click", (e) => {
  const inf = e.target.closest("[data-undo]")?.dataset.undo;
  if (inf) driverAction("Putting the previous driver back…", () => invoke("undo_driver", { inf }));
});
listen("drivers-started", () => refreshDrivers());
listen("drivers-finished", () => refreshDrivers());
refreshDrivers();

// Lets the page open in a plain browser for design work, with example data.
async function mockInvoke(cmd) {
  if (cmd === "get_state") {
    return { settings: { schedule: "daily", notify: true, launch_at_login: false, check_updates: true, details: false }, latest: null, history: [], running: false };
  }
  if (cmd === "load_demo") return (await fetch("demo-view.json")).json();
  throw new Error(`${cmd} needs the desktop app`);
}
