"use strict";
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const { open: openFile } = window.__TAURI__.dialog;

const ACTIVE = ["Connected", "Connecting", "Reconnecting", "Disconnecting"];
const $ = (s) => document.querySelector(s);

let items = [];
let selected = null;
let settings = {};
let liveLog = null; // {name, el} while the log dialog is open

// ---------- helpers ----------
const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const info = (n) => items.find((i) => i.name === n);
const isActive = (n) => ACTIVE.includes(info(n)?.state);

function toast(msg) {
  const t = $("#toast");
  t.textContent = String(msg);
  t.classList.remove("hidden");
  clearTimeout(toast.t);
  toast.t = setTimeout(() => t.classList.add("hidden"), 4500);
}
async function call(cmd, args) {
  try {
    return await invoke(cmd, args);
  } catch (e) {
    toast(e);
    throw e;
  }
}

// ---------- list ----------
async function refresh() {
  items = await invoke("list");
  if (!info(selected)) selected = null;
  render();
}

function render() {
  const list = $("#list");
  list.innerHTML = "";
  for (const it of items) {
    const row = document.createElement("div");
    row.className = "item" + (it.name === selected ? " sel" : "");
    row.innerHTML = `<span class="lock ${it.state === "Connected" ? "on" : ""}">&#128274;</span>
      <span class="name">${esc(it.name)}</span>
      ${it.kind === "WireGuard" ? '<span class="tag">WireGuard</span>' : ""}
      <span class="status">${it.state}</span>`;
    row.onclick = () => select(it.name);
    row.ondblclick = () => toggle(it.name);
    row.oncontextmenu = (e) => {
      e.preventDefault();
      select(it.name);
      showMenu(e.clientX, e.clientY, rowMenu());
    };
    list.appendChild(row);
  }
}

function select(name) {
  selected = name;
  render();
}

// ---------- menus ----------
function showMenu(x, y, entries) {
  const m = $("#menu");
  m.innerHTML = "";
  for (const e of entries) {
    if (e === "-") {
      m.appendChild(document.createElement("hr"));
      continue;
    }
    const d = document.createElement("div");
    d.textContent = e.label;
    if (e.off) d.className = "off";
    d.onclick = () => {
      hideMenu();
      e.run();
    };
    m.appendChild(d);
  }
  m.classList.remove("hidden");
  const r = m.getBoundingClientRect();
  m.style.left = Math.min(x, innerWidth - r.width - 4) + "px";
  m.style.top = Math.min(y, innerHeight - r.height - 4) + "px";
}
function hideMenu() {
  $("#menu").classList.add("hidden");
}
document.addEventListener("mousedown", (e) => {
  if (!e.target.closest("#menu") && !e.target.closest("#btn-gear, #btn-add")) hideMenu();
});
document.addEventListener("keydown", (e) => e.key === "Escape" && (hideMenu(), closeDialog()));

function rowMenu() {
  const has = !!selected;
  return [
    { label: isActive(selected) ? "Disconnect" : "Connect", off: !has, run: () => toggle(selected) },
    "-",
    { label: "Edit", off: !has, run: editConfig },
    { label: "Duplicate", off: !has, run: duplicate },
    { label: "Delete", off: !has, run: remove },
    "-",
    { label: "Details…", off: !has, run: showDetails },
    { label: "Connection Log…", off: !has, run: showLog },
  ];
}

// ---------- dialogs ----------
function dialog(html) {
  $("#dialog").innerHTML = html;
  $("#overlay").classList.remove("hidden");
  return $("#dialog");
}
function closeDialog() {
  liveLog = null;
  $("#overlay").classList.add("hidden");
  $("#dialog").innerHTML = "";
}
function confirmDialog(title, body, okLabel, danger) {
  return new Promise((resolve) => {
    const d = dialog(`<h2>${esc(title)}</h2><div class="dim">${esc(body)}</div>
      <div class="actions"><button id="d-no">Cancel</button>
      <button id="d-ok" class="${danger ? "danger" : "primary"}">${esc(okLabel)}</button></div>`);
    d.querySelector("#d-no").onclick = () => (closeDialog(), resolve(false));
    d.querySelector("#d-ok").onclick = () => (closeDialog(), resolve(true));
  });
}

// ---------- actions ----------
async function importFile() {
  const path = await openFile({
    multiple: false,
    filters: [{ name: "VPN configs", extensions: ["ovpn", "conf"] }],
  });
  if (!path) return;
  const res = await call("import_profile", { path });
  selected = res.name;
  if (res.warnings.length) toast("Imported, but: " + res.warnings.join("; "));
  refresh();
  refreshAutoconnect();
}

async function toggle(name) {
  if (!name) return;
  if (isActive(name)) {
    if (settings.confirm_disconnect && !(await confirmDialog(`Disconnect “${name}”?`, "", "Disconnect", true))) return;
    return call("disconnect", { name });
  }
  const it = info(name);
  if (it.needs_auth) {
    const d = dialog(`<h2>Sign in to ${esc(name)}</h2>
      <input type="text" id="u" placeholder="Username" autocomplete="off" />
      <input type="password" id="p" placeholder="Password" />
      <div class="actions"><button id="d-no">Cancel</button><button id="d-ok" class="primary">Connect</button></div>`);
    d.querySelector("#u").focus();
    d.querySelector("#d-no").onclick = closeDialog;
    d.querySelector("#d-ok").onclick = () => {
      const username = d.querySelector("#u").value, password = d.querySelector("#p").value;
      closeDialog();
      call("connect", { name, username, password });
    };
    d.querySelector("#p").onkeydown = (e) => e.key === "Enter" && d.querySelector("#d-ok").click();
  } else {
    call("connect", { name });
  }
}

async function editConfig() {
  if (!selected) return;
  const name = selected;
  if (isActive(name)) return toast("Disconnect first.");
  const text = await call("read_config", { name });
  const d = dialog(`<h2>Edit ${esc(name)}</h2><textarea id="t" spellcheck="false"></textarea>
    <div class="actions"><button id="d-no">Cancel</button><button id="d-ok" class="primary">Save</button></div>`);
  d.querySelector("#t").value = text;
  d.querySelector("#d-no").onclick = closeDialog;
  d.querySelector("#d-ok").onclick = async () => {
    await call("write_config", { name, text: d.querySelector("#t").value });
    closeDialog();
    refresh();
  };
}

async function duplicate() {
  if (!selected) return;
  await call("duplicate_profile", { name: selected });
  refresh();
  refreshAutoconnect();
}

async function remove() {
  if (!selected) return;
  if (isActive(selected)) return toast("Disconnect first.");
  if (!(await confirmDialog(`Delete “${selected}”?`, "It is removed from the list. The config file stays on disk.", "Delete", true))) return;
  await call("remove_profile", { name: selected });
  selected = null;
  refresh();
  refreshAutoconnect();
}

function showDetails() {
  const it = info(selected);
  if (!it) return;
  const d = dialog(`<h2>Details – ${esc(it.name)}</h2><pre>${esc(
    `Name:   ${it.name}\nState:  ${it.state}\nType:   ${it.kind}\nFile:   ${it.path}\nAuth:   ${it.needs_auth ? "username/password" : "none prompted"}`
  )}</pre><div class="actions"><button id="d-ok" class="primary">Close</button></div>`);
  d.querySelector("#d-ok").onclick = closeDialog;
}

async function showLog() {
  if (!selected) return;
  const name = selected;
  const lines = await invoke("get_log", { name });
  const d = dialog(`<h2>Connection Log – ${esc(name)}</h2><pre id="log"></pre>
    <div class="actions"><button id="d-ok" class="primary">Close</button></div>`);
  const pre = d.querySelector("#log");
  pre.textContent = lines.join("\n");
  pre.scrollTop = pre.scrollHeight;
  liveLog = { name, el: pre };
  d.querySelector("#d-ok").onclick = closeDialog;
}

// ---------- bottom bar ----------
$("#btn-add").onclick = (e) => {
  const r = e.currentTarget.getBoundingClientRect();
  showMenu(r.left, r.top - 40, [{ label: "Import from file…", run: importFile }]);
};
$("#btn-remove").onclick = remove;
$("#btn-edit").onclick = editConfig;
$("#btn-gear").onclick = (e) => {
  const r = e.currentTarget.getBoundingClientRect();
  showMenu(r.left - 100, r.top - 190, rowMenu());
};

// ---------- tabs & settings ----------
document.querySelectorAll(".tab").forEach((b) => {
  b.onclick = () => {
    document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + b.dataset.page));
  };
});

async function saveSettings() {
  await call("set_settings", { settings });
}
function applyTheme() {
  document.documentElement.dataset.theme = settings.theme === "light" ? "light" : "dark";
}
function refreshAutoconnect() {
  const sel = $("#s-autoconnect");
  sel.innerHTML = `<option value="">None</option>` + items.map((i) => `<option>${esc(i.name)}</option>`).join("");
  sel.value = settings.autoconnect || "";
}

function bindSettings() {
  $("#s-theme").value = settings.theme;
  $("#s-theme").onchange = (e) => ((settings.theme = e.target.value), applyTheme(), saveSettings());
  $("#s-quit").checked = settings.disconnect_on_quit;
  $("#s-quit").onchange = (e) => ((settings.disconnect_on_quit = e.target.checked), saveSettings());
  $("#s-confirm").checked = settings.confirm_disconnect;
  $("#s-confirm").onchange = (e) => ((settings.confirm_disconnect = e.target.checked), saveSettings());
  $("#s-bin").value = settings.openvpn_bin;
  $("#s-bin").onchange = async (e) => {
    settings.openvpn_bin = e.target.value.trim() || "openvpn";
    await saveSettings();
    $("#s-version").textContent = await invoke("openvpn_version");
    runCheck();
  };
  $("#s-updates").checked = settings.check_updates;
  $("#s-updates").onchange = (e) => ((settings.check_updates = e.target.checked), saveSettings());
  $("#s-repo").value = settings.update_repo;
  $("#s-repo").onchange = (e) => ((settings.update_repo = e.target.value.trim()), saveSettings());
  $("#s-extra").value = settings.extra_args;
  $("#s-extra").onchange = (e) => ((settings.extra_args = e.target.value), saveSettings());
  $("#s-autoconnect").onchange = (e) => ((settings.autoconnect = e.target.value), saveSettings());
  refreshAutoconnect();
}

// ---------- system check ----------
async function runCheck() {
  const reqs = await invoke("check_requirements");
  $("#reqs").innerHTML = reqs
    .map(
      (r) => `<div class="req"><span class="mark ${r.ok ? "ok" : "bad"}">${r.ok ? "&#10003;" : "!"}</span>
      <span class="what">${esc(r.label)} <span class="dim">· needed for ${esc(r.needed_for)}</span>
      <small>${esc(r.ok ? r.detail : r.hint)}</small></span></div>`
    )
    .join("");
  const missing = reqs.filter((r) => !r.ok);
  const banner = $("#banner");
  if (missing.length) {
    banner.textContent = `Missing: ${missing.map((r) => r.label.split(":")[0]).join(", ")}. Click for how to install.`;
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }
}
$("#banner").onclick = () => document.querySelector('.tab[data-page="advanced"]').click();
$("#btn-recheck").onclick = runCheck;

// ---------- updates ----------
const METHOD = {
  installer: "The installer will start and replace this version.",
  deb: "The new .deb is installed with your administrator password, then Fluidity restarts.",
  rpm: "The new .rpm is installed with your administrator password, then Fluidity restarts.",
  appimage: "This AppImage is replaced by the new one, then Fluidity restarts.",
  dmg: "The disk image opens: drag Fluidity to Applications, replacing the old one.",
};
const fmtMB = (n) => (n / 1048576).toFixed(1) + " MB";

async function checkForUpdate({ manual }) {
  const status = $("#update-status");
  if (manual) status.textContent = "Checking…";
  let info;
  try {
    info = await invoke("check_update");
  } catch (e) {
    if (manual) status.textContent = String(e);
    return;
  }
  if (!info.newer) {
    if (manual) status.textContent = `You are up to date (version ${info.current}).`;
    return;
  }
  if (manual) status.textContent = `Version ${info.latest} is available.`;
  if (!manual && settings.skipped_version === info.latest) return; // chose to stay on this one
  showUpdate(info);
}

function showUpdate(info) {
  const active = items.some((i) => ["Connected", "Connecting", "Reconnecting"].includes(i.state));
  const d = dialog(`<h2>Update available: ${esc(info.latest)}</h2>
    <div class="dim">You have ${esc(info.current)}.${info.asset ? ` Download: ${esc(info.asset.name)} (${fmtMB(info.asset.size)}).` : ""}</div>
    ${info.notes ? `<pre class="notes">${esc(info.notes)}</pre>` : ""}
    ${info.asset ? `<div class="dim small">${esc(METHOD[info.method] || "")}</div>` : `<div class="warn">No file for this system was found in the release.</div>`}
    ${active && info.asset ? `<div class="warn">Installing disconnects your active VPN connections.</div>` : ""}
    <div class="actions">
      <button id="u-stay">Stay on ${esc(info.current)}</button>
      ${info.asset ? `<button id="u-ok" class="primary">Install ${esc(info.latest)}</button>`
                   : `<button id="u-page" class="primary">Open release page</button>`}
    </div>`);
  d.querySelector("#u-stay").onclick = () => confirmStay(info);
  if (info.asset) d.querySelector("#u-ok").onclick = () => installUpdate(info);
  else d.querySelector("#u-page").onclick = () => call("open_url", { url: info.page });
}

function confirmStay(info) {
  const d = dialog(`<h2>Stay on version ${esc(info.current)}?</h2>
    <div class="warn">Version ${esc(info.latest)} may contain security fixes and bug fixes that you will not get. Staying on an old
    version can leave known problems unfixed.</div>
    <div class="dim small">You will not be asked about ${esc(info.latest)} again at launch. You can update at any time from About → Check for updates.</div>
    <div class="actions"><button id="s-back" class="primary">Go back</button><button id="s-stay" class="danger">Stay on ${esc(info.current)}</button></div>`);
  d.querySelector("#s-back").onclick = () => showUpdate(info);
  d.querySelector("#s-stay").onclick = async () => {
    settings.skipped_version = info.latest;
    await saveSettings();
    closeDialog();
  };
}

async function installUpdate(info) {
  const d = dialog(`<h2>Installing ${esc(info.latest)}</h2>
    <div class="dim" id="u-msg">Downloading ${esc(info.asset.name)} …</div>
    <div class="bar"><i id="u-bar"></i></div>`);
  const un = await listen("update-progress", ({ payload }) => {
    const pct = payload.total ? Math.min(100, (payload.done / payload.total) * 100) : 0;
    d.querySelector("#u-bar").style.width = pct + "%";
    d.querySelector("#u-msg").textContent = `Downloading… ${fmtMB(payload.done)} of ${fmtMB(payload.total)}`;
  });
  try {
    d.querySelector("#u-msg").textContent = "Downloading…";
    const msg = await invoke("install_update", { asset: info.asset });
    un();
    dialog(`<h2>Update</h2><div class="dim">${esc(msg)}</div><div class="actions"><button id="d-ok" class="primary">OK</button></div>`)
      .querySelector("#d-ok").onclick = closeDialog;
  } catch (e) {
    un();
    const d2 = dialog(`<h2>Update failed</h2><div class="warn">${esc(String(e))}</div>
      <div class="dim small">Your current version was not changed unless the message says otherwise.</div>
      <div class="actions"><button id="d-ok" class="primary">Close</button></div>`);
    d2.querySelector("#d-ok").onclick = closeDialog;
  }
}

$("#btn-update").onclick = () => checkForUpdate({ manual: true });

// ---------- events ----------
listen("vpn-state", ({ payload }) => {
  const it = info(payload.name);
  if (it) it.state = payload.state;
  render();
});
listen("vpn-log", ({ payload }) => {
  if (liveLog && liveLog.name === payload.name) {
    liveLog.el.textContent += (liveLog.el.textContent ? "\n" : "") + payload.line;
    liveLog.el.scrollTop = liveLog.el.scrollHeight;
  }
});

// ---------- start ----------
(async () => {
  settings = await invoke("get_settings");
  applyTheme();
  await refresh();
  bindSettings();
  runCheck();
  invoke("app_version").then((v) => ($("#about-version").textContent = "Version " + v));
  if (settings.check_updates) setTimeout(() => checkForUpdate({ manual: false }), 1500);
  $("#s-dir").textContent = await invoke("config_dir");
  invoke("openvpn_version").then((v) => ($("#s-version").textContent = v));
  if (settings.autoconnect && info(settings.autoconnect)) toggle(settings.autoconnect);
})();
