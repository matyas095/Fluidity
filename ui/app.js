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
  };
  $("#s-extra").value = settings.extra_args;
  $("#s-extra").onchange = (e) => ((settings.extra_args = e.target.value), saveSettings());
  $("#s-autoconnect").onchange = (e) => ((settings.autoconnect = e.target.value), saveSettings());
  refreshAutoconnect();
}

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
  $("#s-dir").textContent = await invoke("config_dir");
  invoke("openvpn_version").then((v) => ($("#s-version").textContent = v));
  if (settings.autoconnect && info(settings.autoconnect)) toggle(settings.autoconnect);
})();
