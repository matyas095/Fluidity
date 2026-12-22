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
let liveDetails = null; // {name, el} while the details dialog is open
let kill = false;
const hist = {}; // name -> [{rx, tx}] bytes/second, newest last
const last = {}; // name -> {t, in, out}
const collapsed = new Set(JSON.parse(localStorage.getItem("collapsed") || "[]"));

// ---------- helpers ----------
const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const info = (n) => items.find((i) => i.name === n);
const isActive = (n) => ACTIVE.includes(info(n)?.state);

function toast(msg, ok) {
  const el = $("#toast");
  el.textContent = t(String(msg));
  el.classList.toggle("ok", !!ok);
  el.classList.remove("hidden");
  clearTimeout(toast.t);
  toast.t = setTimeout(() => el.classList.add("hidden"), 4500);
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

function sparkSvg(name) {
  const h = hist[name];
  if (!h || h.length < 2) return "";
  const max = Math.max(1, ...h.map((p) => p.rx + p.tx));
  const pts = h.map((p, i) => `${((i / (h.length - 1)) * 70).toFixed(1)},${(15 - ((p.rx + p.tx) / max) * 14).toFixed(1)}`).join(" ");
  return `<svg class="spark" viewBox="0 0 70 16"><polyline points="${pts}" fill="none" stroke="currentColor" stroke-width="1.2"/></svg>`;
}

function rowEl(it, inFolder) {
  const row = document.createElement("div");
  row.className = "item" + (it.name === selected ? " sel" : "") + (inFolder ? " in-folder" : "");
  row.innerHTML = `<span class="lock ${it.state === "Connected" ? "on" : ""}">&#128274;</span>
    <span class="name">${esc(it.name)}</span>
    ${it.kind === "WireGuard" ? '<span class="tag">WireGuard</span>' : ""}
    ${it.state === "Connected" ? sparkSvg(it.name) : ""}
    <span class="status">${it.state}<span class="hsnote" data-n="${esc(it.name)}"></span></span>`;
  row.onclick = () => select(it.name);
  row.ondblclick = () => toggle(it.name);
  row.oncontextmenu = (e) => {
    e.preventDefault();
    select(it.name);
    showMenu(e.clientX, e.clientY, rowMenu());
  };
  return row;
}

function visibleItems() {
  const q = ($("#search").value || "").trim().toLowerCase();
  return q ? items.filter((i) => i.name.toLowerCase().includes(q) || (i.folder || "").toLowerCase().includes(q)) : items;
}

// "Connected, no handshake": a WireGuard connection that is up but has not (or not for a long time) shaken hands with
// the server. Nothing is shown while the handshake is recent, and for OpenVPN. `hsInfo[name] = {hs, seen}`, fed by the
// vpn-stats events (hs: unix seconds, 0 = none yet; undefined = not known here).
const hsInfo = {};
const HS_GRACE_MS = 10000; // the first handshake needs a moment
const HS_STALE_S = 180;    // WireGuard re-keys about every 2 minutes while traffic flows
function hsNote(name) {
  const it = info(name), h = hsInfo[name];
  if (!it || it.kind !== "WireGuard" || it.state !== "Connected" || !h || h.hs == null) return "";
  if (h.hs === 0) return Date.now() - h.seen > HS_GRACE_MS ? ", " + t("no handshake") : "";
  const ago = Math.floor(Date.now() / 1000) - h.hs;
  if (ago <= HS_STALE_S) return "";
  return ", " + t("no handshake for") + " " + (ago < 5400 ? Math.round(ago / 60) + " min" : (ago / 3600).toFixed(1) + " h");
}
function updateNotes() {
  document.querySelectorAll(".hsnote").forEach((el) => {
    const n = hsNote(el.dataset.n);
    el.textContent = n;
  });
}
setInterval(updateNotes, 3000);

function render() {
  const list = $("#list");
  list.innerHTML = "";
  const search = $("#search");
  search.classList.toggle("hidden", items.length < 6 && !search.value);
  const shown = visibleItems();
  const searching = !!search.value.trim();
  for (const it of shown.filter((i) => !i.folder)) list.appendChild(rowEl(it, false));
  const folders = [...new Set(shown.filter((i) => i.folder).map((i) => i.folder))].sort((a, b) => a.localeCompare(b));
  for (const f of folders) {
    const inside = shown.filter((i) => i.folder === f);
    const open = searching || !collapsed.has(f);
    const head = document.createElement("div");
    head.className = "folder";
    head.innerHTML = `<span>${open ? "&#9662;" : "&#9656;"}</span> ${esc(f)}<span class="count">${inside.filter((i) => i.state === "Connected").length ? "● " : ""}${inside.length}</span>`;
    head.onclick = () => {
      collapsed.has(f) ? collapsed.delete(f) : collapsed.add(f);
      localStorage.setItem("collapsed", JSON.stringify([...collapsed]));
      render();
    };
    list.appendChild(head);
    if (open) for (const it of inside) list.appendChild(rowEl(it, true));
  }
  translateTree(list);
  updateNotes();
}
$("#search").oninput = render;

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
  translateTree(m);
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
    { label: "Forget saved login", off: !has || !(info(selected)?.saved_login || info(selected)?.saved_key), run: forgetLogin },
    { label: "Options…", off: !has, run: showOptions },
    { label: "Details…", off: !has, run: showDetails },
    { label: "Connection Log…", off: !has, run: showLog },
  ];
}

// ---------- dialogs ----------
function dialog(html) {
  $("#dialog").innerHTML = html;
  $("#dialog").classList.remove("wide");
  translateTree($("#dialog"));
  $("#overlay").classList.remove("hidden");
  return $("#dialog");
}
function closeDialog() {
  liveLog = null;
  liveDetails = null;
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
  await refresh(); // fresh needs_key / saved_login flags before deciding what to ask
  const it = info(name);
  const askLogin = it.needs_auth && !it.saved_login, askKey = it.needs_key && !it.saved_key;
  if (askLogin || askKey) {
    const d = dialog(`<h2>${askLogin ? "Sign in to" : "Unlock"} ${esc(name)}</h2>
      ${askLogin ? `<input type="text" id="u" placeholder="Username" autocomplete="off" />
      <input type="password" id="p" placeholder="Password" />` : ""}
      ${askKey ? `<input type="password" id="k" placeholder="Private key passphrase" />` : ""}
      <label class="dim small"><input type="checkbox" id="remember" /> Remember in the system keychain</label>
      <div class="actions"><button id="d-no">Cancel</button><button id="d-ok" class="primary">Connect</button></div>`);
    d.querySelector(askLogin ? "#u" : "#k").focus();
    d.querySelector("#d-no").onclick = closeDialog;
    d.querySelector("#d-ok").onclick = async () => {
      const username = askLogin ? d.querySelector("#u").value : undefined, password = askLogin ? d.querySelector("#p").value : undefined;
      const keyPassphrase = askKey ? d.querySelector("#k").value : undefined;
      const remember = d.querySelector("#remember").checked;
      closeDialog();
      if (remember) {
        try {
          if (askLogin) await invoke("save_login", { name, username, password });
          if (askKey) await invoke("save_key_passphrase", { name, passphrase: keyPassphrase });
          await refresh();
        } catch (e) { toast(e); }
      }
      call("connect", { name, username, password, keyPassphrase });
    };
    d.querySelector(askKey ? "#k" : "#p").onkeydown = (e) => { if (e.key === "Enter") d.querySelector("#d-ok").click(); };
  } else {
    call("connect", { name }); // a saved login is read from the keychain by the backend
  }
}

async function forgetLogin() {
  await call("forget_login", { name: selected });
  toast("Saved login removed.", true);
  refresh();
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

const fmtBytes = (n) => (n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : n < 1073741824 ? (n / 1048576).toFixed(1) + " MB" : (n / 1073741824).toFixed(2) + " GB");
const fmtDur = (sec) => [Math.floor(sec / 3600), Math.floor((sec % 3600) / 60), sec % 60].map((x) => String(x).padStart(2, "0")).join(":");

async function showDetails() {
  const it = info(selected);
  if (!it) return;
  const d = dialog(`<h2>Details – ${esc(it.name)}</h2><pre class="stats" id="det"></pre>
    <svg class="graph" id="graph" viewBox="0 0 300 90" preserveAspectRatio="none"></svg>
    <div class="legend"><span class="d" style="background:#4ea1ff"></span>Download<span class="d" style="background:#f2a33a"></span>Upload <span id="peak"></span></div>
    <div class="actions"><button id="d-ok" class="primary">Close</button></div>`);
  d.querySelector("#d-ok").onclick = closeDialog;
  liveDetails = { name: it.name, el: d.querySelector("#det"), stats: await invoke("get_stats", { name: it.name }) };
  renderDetails();
}

// the latest handshake with the server: "12 s ago (14:03:22)". WireGuard re-keys about every 2 minutes while traffic
// flows, so a much older one means the tunnel is not working.
function fmtHandshake(ts, kind) {
  if (ts == null) return t(kind === "WireGuard" ? "not available on this system (needs the Linux admin helper)" : "none seen yet");
  if (ts === 0) return t("none yet (no traffic has gone through the tunnel?)");
  const ago = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  const age = ago < 90 ? `${ago} s` : ago < 5400 ? `${Math.round(ago / 60)} min` : `${(ago / 3600).toFixed(1)} h`;
  const at = new Date(ts * 1000).toLocaleTimeString();
  const stale = kind === "WireGuard" && ago > 180 ? "  ⚠ " + t("old: the tunnel may not be working") : "";
  return `${age} ${t("ago")} (${at})${stale}`;
}

function renderDetails() {
  if (!liveDetails) return;
  const it = info(liveDetails.name);
  if (!it) return;
  const st = liveDetails.stats;
  const lines = [
    `Name:        ${it.name}`,
    `State:       ${t(it.state)}`,
    `Type:        ${it.kind}`,
    `File:        ${it.path}`,
    `Auth:        ${it.needs_auth ? "username/password" : "none prompted"}`,
  ];
  if (it.state === "Connected" && st) {
    lines.push("", `Connected:   ${fmtDur(Math.max(0, Math.floor(Date.now() / 1000) - st.since))}`);
    if (st.tunnel_ip) lines.push(`Tunnel IP:   ${st.tunnel_ip}`);
    if (st.server_ip) lines.push(`Server:      ${st.server_ip}`);
    lines.push(`Handshake:   ${fmtHandshake(st.handshake, it.kind)}`);
    if (it.kind === "OpenVPN" || st.handshake != null) lines.push(`Downloaded:  ${fmtBytes(st.bytes_in)}`, `Uploaded:    ${fmtBytes(st.bytes_out)}`);
  }
  liveDetails.el.textContent = lines.join("\n");
  drawGraph(it.name);
}

function drawGraph(name) {
  const g = $("#graph");
  if (!g) return;
  const h = hist[name] || [];
  const max = Math.max(1024, ...h.map((p) => Math.max(p.rx, p.tx)));
  const line = (k) => h.map((p, i) => `${h.length < 2 ? 0 : ((i / (h.length - 1)) * 300).toFixed(1)},${(88 - (p[k] / max) * 84).toFixed(1)}`).join(" ");
  g.innerHTML = h.length < 2 ? "" : `<polyline class="rx" points="${line("rx")}"/><polyline class="tx" points="${line("tx")}"/>`;
  const now = h[h.length - 1];
  $("#peak").textContent = now ? `  ↓ ${fmtBytes(now.rx)}/s  ↑ ${fmtBytes(now.tx)}/s  (scale ${fmtBytes(max)}/s)` : "";
}
setInterval(renderDetails, 1000);

// ---- per-connection options: scripts and kill switch ----
async function showOptions() {
  if (!selected) return;
  const name = selected;
  const o = await call("get_opts", { name });
  const d = dialog(`<h2>Options – ${esc(name)}</h2>
    <div class="form">
      <label>Before connecting</label><input type="text" id="o-pre-c" spellcheck="false" />
      <label>After connecting</label><input type="text" id="o-post-c" spellcheck="false" />
      <label>Before disconnecting</label><input type="text" id="o-pre-d" spellcheck="false" />
      <label>After disconnecting</label><input type="text" id="o-post-d" spellcheck="false" />
      <label>Kill switch</label><span><input type="checkbox" id="o-ks" /> <span class="dim small">block traffic outside the VPN (OpenVPN; needs admin rights)</span></span>
      <label>Folder</label><input type="text" id="o-folder" spellcheck="false" placeholder="none" />
      <label>Only these networks</label><input type="text" id="o-routes" spellcheck="false" placeholder="everything, or e.g. 10.0.0.0/8, 192.168.5.0/24" />
    </div>
    <div class="dim small">Scripts run as you (<code>sh -c</code> / <code>cmd /C</code>), at most 60 seconds, with FLUIDITY_NAME, FLUIDITY_EVENT,
    FLUIDITY_TUNNEL_IP and FLUIDITY_SERVER_IP set. A failing before-connect script stops the connection.</div>
    <div class="actions"><button id="d-no">Cancel</button><button id="d-ok" class="primary">Save</button></div>`);
  d.classList.add("wide");
  d.querySelector("#o-pre-c").value = o.pre_connect;
  d.querySelector("#o-post-c").value = o.post_connect;
  d.querySelector("#o-pre-d").value = o.pre_disconnect;
  d.querySelector("#o-post-d").value = o.post_disconnect;
  d.querySelector("#o-ks").checked = o.kill_switch;
  d.querySelector("#o-folder").value = o.folder;
  d.querySelector("#o-routes").value = o.split_routes;
  d.querySelector("#d-no").onclick = closeDialog;
  d.querySelector("#d-ok").onclick = async () => {
    await call("set_opts", { name, opts: {
      pre_connect: d.querySelector("#o-pre-c").value, post_connect: d.querySelector("#o-post-c").value,
      pre_disconnect: d.querySelector("#o-pre-d").value, post_disconnect: d.querySelector("#o-post-d").value,
      kill_switch: d.querySelector("#o-ks").checked, folder: d.querySelector("#o-folder").value,
      split_routes: d.querySelector("#o-routes").value, saved_login: o.saved_login } });
    closeDialog();
    refresh();
  };
}

// ---- new / imported connections ----
async function addImported(res) {
  selected = res.name;
  if (res.warnings.length) toast("Imported, but: " + res.warnings.join("; "));
  await refresh();
  refreshAutoconnect();
}

function importLink() {
  const d = dialog(`<h2>Import from link</h2><div class="dim small">A https:// link to an .ovpn or WireGuard .conf file.</div>
    <input type="text" id="url" placeholder="Link to a configuration (https)" spellcheck="false" />
    <div class="actions"><button id="d-no">Cancel</button><button id="d-ok" class="primary">Import</button></div>`);
  d.querySelector("#url").focus();
  d.querySelector("#d-no").onclick = closeDialog;
  d.querySelector("#d-ok").onclick = async () => {
    const url = d.querySelector("#url").value.trim();
    closeDialog();
    try { await addImported(await invoke("import_url", { url })); } catch (e) { toast(e); }
  };
}

function textImport(title, template) {
  const d = dialog(`<h2>${esc(title)}</h2>
    <input type="text" id="n" placeholder="Name" spellcheck="false" />
    <textarea id="t" spellcheck="false" placeholder="Paste the configuration here"></textarea>
    <div class="dim small">OpenVPN or WireGuard is detected from the text. Paths to certificate files are not copied: use inline &lt;ca&gt; blocks or import the file instead.</div>
    <div class="actions"><button id="d-no">Cancel</button><button id="d-ok" class="primary">Create</button></div>`);
  d.classList.add("wide");
  d.querySelector("#t").value = template || "";
  d.querySelector("#d-no").onclick = closeDialog;
  d.querySelector("#d-ok").onclick = async () => {
    const name = d.querySelector("#n").value, text = d.querySelector("#t").value;
    try { const r = await invoke("create_profile", { name, text }); closeDialog(); await addImported(r); } catch (e) { toast(e); }
  };
}

function newWireGuard() {
  const d = dialog(`<h2>New WireGuard connection</h2>
    <div class="form">
      <label>Name</label><input type="text" id="w-name" spellcheck="false" />
      <label>Private key</label><div class="row2"><input type="text" id="w-priv" spellcheck="false" /><button id="w-gen">Generate</button></div>
      <label>Public key</label><input type="text" id="w-mypub" readonly placeholder="give this to the server" />
      <label>Address</label><input type="text" id="w-addr" placeholder="10.0.0.2/32" spellcheck="false" />
      <label>DNS</label><input type="text" id="w-dns" placeholder="1.1.1.1 (optional)" spellcheck="false" />
      <label>Server public key</label><input type="text" id="w-pub" spellcheck="false" />
      <label>Preshared key (optional)</label><input type="text" id="w-psk" spellcheck="false" />
      <label>Endpoint</label><input type="text" id="w-end" placeholder="vpn.example.com:51820" spellcheck="false" />
      <label>Allowed IPs</label><input type="text" id="w-allow" spellcheck="false" />
    </div>
    <div class="actions"><button id="d-no">Cancel</button><button id="d-ok" class="primary">Create</button></div>`);
  d.classList.add("wide");
  d.querySelector("#w-allow").value = "0.0.0.0/0, ::/0";
  d.querySelector("#d-no").onclick = closeDialog;
  d.querySelector("#w-gen").onclick = async () => {
    try {
      const k = await invoke("wg_genkey");
      d.querySelector("#w-priv").value = k.private_key;
      d.querySelector("#w-mypub").value = k.public_key;
    } catch (e) { toast(e); }
  };
  d.querySelector("#d-ok").onclick = async () => {
    const v = (id) => d.querySelector(id).value.trim();
    if (!v("#w-priv") || !v("#w-addr") || !v("#w-pub") || !v("#w-end")) return toast("Fill in the private key, address, server public key and endpoint.");
    const opt = (key, val) => (val ? `${key} = ${val}` : null);
    const text = [
      "[Interface]", `PrivateKey = ${v("#w-priv")}`, `Address = ${v("#w-addr")}`, opt("DNS", v("#w-dns")),
      "", "[Peer]", `PublicKey = ${v("#w-pub")}`, opt("PresharedKey", v("#w-psk")), `Endpoint = ${v("#w-end")}`,
      `AllowedIPs = ${v("#w-allow") || "0.0.0.0/0, ::/0"}`, "PersistentKeepalive = 25", "",
    ].filter((line) => line !== null).join("\n");
    try { const r = await invoke("create_profile", { name: v("#w-name"), text }); closeDialog(); await addImported(r); } catch (e) { toast(e); }
  };
}

const OVPN_TEMPLATE = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\ncipher AES-256-GCM\nverb 3\n\n<ca>\n-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n</ca>\n";

async function showLog() {
  if (!selected) return;
  const name = selected;
  const lines = await invoke("get_log", { name });
  const d = dialog(`<h2>Connection Log – ${esc(name)}</h2><pre id="log"></pre>
    <div class="actions"><button id="d-copy">Copy log</button><button id="d-ok" class="primary">Close</button></div>`);
  d.querySelector("#d-copy").onclick = async () => {
    await navigator.clipboard.writeText(d.querySelector("#log").textContent);
    toast("Copied", true);
  };
  const pre = d.querySelector("#log");
  pre.textContent = lines.join("\n");
  pre.scrollTop = pre.scrollHeight;
  liveLog = { name, el: pre };
  d.querySelector("#d-ok").onclick = closeDialog;
}

// ---------- bottom bar ----------
$("#btn-add").onclick = (e) => {
  const r = e.currentTarget.getBoundingClientRect();
  showMenu(r.left, r.top - 175, [
    { label: "Import from file…", run: importFile },
    { label: "Import from link…", run: importLink },
    { label: "Paste configuration…", run: () => textImport("Paste configuration", "") },
    "-",
    { label: "New WireGuard connection…", run: newWireGuard },
    { label: "New OpenVPN connection…", run: () => textImport("New OpenVPN connection", OVPN_TEMPLATE) },
  ]);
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
  const w = $("#s-wifi-conn");
  w.innerHTML = `<option value="">None</option>` + items.map((i) => `<option>${esc(i.name)}</option>`).join("");
  w.value = settings.wifi_connection || "";
}

const { save: saveFile } = window.__TAURI__.dialog;
async function backupDialog(isExport) {
  const path = isExport
    ? await saveFile({ defaultPath: "fluidity-backup.fldbk", filters: [{ name: "Fluidity backup", extensions: ["fldbk"] }] })
    : await openFile({ multiple: false, filters: [{ name: "Fluidity backup", extensions: ["fldbk"] }] });
  if (!path) return;
  const d = dialog(`<h2>${isExport ? "Back up all connections" : "Restore a backup"}</h2>
    <input type="password" id="bk-pw" placeholder="${isExport ? "Choose a password (8+ characters)" : "Backup password"}" />
    <div class="actions"><button id="d-no">Cancel</button><button id="d-ok" class="primary">${isExport ? "Back up" : "Restore"}</button></div>`);
  d.querySelector("#bk-pw").focus();
  d.querySelector("#d-no").onclick = closeDialog;
  d.querySelector("#d-ok").onclick = async () => {
    const password = d.querySelector("#bk-pw").value;
    try {
      if (isExport) {
        const n = await invoke("export_backup", { path, password });
        toast(`Backed up ${n} connection(s).`, true);
      } else {
        const added = await invoke("import_backup", { path, password });
        toast(`Restored ${added.length} connection(s).`, true);
        await refresh();
        refreshAutoconnect();
      }
      closeDialog();
    } catch (e) {
      toast(e);
    }
  };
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
  $("#s-tray").checked = settings.close_to_tray;
  $("#s-tray").onchange = (e) => ((settings.close_to_tray = e.target.checked), saveSettings());
  $("#s-notify").checked = settings.notifications;
  $("#s-notify").onchange = (e) => ((settings.notifications = e.target.checked), saveSettings());
  $("#s-wifi").checked = settings.wifi_rules;
  $("#s-wifi").onchange = (e) => ((settings.wifi_rules = e.target.checked), saveSettings());
  $("#s-trusted").value = settings.trusted_networks;
  $("#s-trusted").onchange = (e) => ((settings.trusted_networks = e.target.value), saveSettings());
  $("#s-wifi-conn").onchange = (e) => ((settings.wifi_connection = e.target.value), saveSettings());
  $("#btn-diag").onclick = async () => {
    const text = await call("diagnostics", { name: selected });
    await navigator.clipboard.writeText(text);
    toast("Diagnostics copied (secrets and addresses removed).", true);
  };
  $("#btn-backup").onclick = () => backupDialog(true);
  $("#btn-restore").onclick = () => backupDialog(false);
  $("#s-reconnect").checked = settings.auto_reconnect;
  $("#s-reconnect").onchange = (e) => ((settings.auto_reconnect = e.target.checked), saveSettings());
  invoke("get_autostart").then((on) => ($("#s-autostart").checked = on));
  $("#s-autostart").onchange = async (e) => {
    try { await invoke("set_autostart", { enabled: e.target.checked }); } catch (err) { e.target.checked = !e.target.checked; toast(err); }
  };
  $("#s-lang").value = settings.language;
  $("#s-lang").onchange = async (e) => {
    settings.language = e.target.value;
    await saveSettings();
    location.reload();
  };
  $("#s-dns").checked = settings.dns_helper;
  $("#s-dns").onchange = (e) => ((settings.dns_helper = e.target.checked), saveSettings());
  if (!/Linux/i.test(navigator.userAgent)) $("#row-dns").classList.add("hidden");
  $("#btn-ks-remove").onclick = async () => {
    try { await invoke("remove_kill_switch"); toast("Kill-switch rules removed.", true); } catch (e) { toast(e); }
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

// ---------- kill switch banner ----------
function setKill(on) {
  kill = on;
  const b = $("#ks-banner");
  b.textContent = t("Kill switch is ON: traffic outside the VPN is blocked. Click to remove the rules.");
  b.classList.toggle("hidden", !on);
}
$("#ks-banner").onclick = async () => {
  if (!(await confirmDialog("Remove the kill-switch rules?", "Traffic outside the VPN will flow again.", "Remove", true))) return;
  try { await invoke("remove_kill_switch"); } catch (e) { toast(e); }
};

// ---------- keyboard ----------
document.addEventListener("keydown", (e) => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || "");
  const dialogOpen = !$("#overlay").classList.contains("hidden");
  if (typing || dialogOpen || !$("#page-connections").classList.contains("active")) return;
  const idx = items.findIndex((i) => i.name === selected);
  if (e.key === "ArrowDown") select(items[Math.min(items.length - 1, idx + 1)]?.name ?? null);
  else if (e.key === "ArrowUp") select(items[Math.max(0, idx - 1)]?.name ?? null);
  else if (e.key === "Enter") toggle(selected);
  else if (e.key === "Delete") remove();
  else if (e.key === "F2" || (e.ctrlKey && e.key === "e")) editConfig();
  else if (e.ctrlKey && e.key === "i") importFile();
  else if (e.ctrlKey && e.key === "d") duplicate();
  else if (e.ctrlKey && e.key === "l") showLog();
  else return;
  e.preventDefault();
});
document.addEventListener("keydown", (e) => {
  if (!e.ctrlKey || !/^[1-5]$/.test(e.key) || !$("#overlay").classList.contains("hidden")) return;
  document.querySelectorAll(".tab")[Number(e.key) - 1]?.click();
  e.preventDefault();
});

// ---------- system check ----------
async function runCheck() {
  const reqs = await invoke("check_requirements");
  $("#reqs").innerHTML = reqs
    .map(
      (r) => `<div class="req"><span class="mark ${r.ok ? "ok" : "bad"}">${r.ok ? "&#10003;" : r.optional ? "i" : "!"}</span>
      <span class="what">${esc(r.label)} <span class="dim">· needed for ${esc(r.needed_for)}</span>
      <small>${esc(r.ok ? r.detail : r.hint)}</small></span></div>`
    )
    .join("");
  const missing = reqs.filter((r) => !r.ok && !r.optional);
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
  if (payload.state !== "Connected") { delete hist[payload.name]; delete last[payload.name]; delete hsInfo[payload.name]; }
  render();
});
listen("vpn-hint", ({ payload }) => toast(payload.hint));
listen("auth-failed", () => refresh());
listen("key-failed", () => { toast("Wrong private key passphrase."); refresh(); });
listen("vpn-stats", ({ payload }) => {
  const s = payload.stats, prev = last[payload.name];
  if (s.handshake != null) hsInfo[payload.name] = { hs: s.handshake, seen: hsInfo[payload.name]?.seen ?? Date.now() };
  updateNotes();
  const now = Date.now();
  if (prev && now > prev.t) {
    const dt = (now - prev.t) / 1000;
    const h = (hist[payload.name] ||= []);
    h.push({ rx: Math.max(0, (s.bytes_in - prev.in) / dt), tx: Math.max(0, (s.bytes_out - prev.out) / dt) });
    if (h.length > 120) h.shift();
  }
  last[payload.name] = { t: now, in: s.bytes_in, out: s.bytes_out };
  if (liveDetails && liveDetails.name === payload.name) {
    liveDetails.stats = payload.stats;
    renderDetails();
  }
});
listen("killswitch", ({ payload }) => setKill(payload.active));
listen("tray-toggle", ({ payload }) => toggle(payload.name));
listen("app-error", ({ payload }) => toast(payload.message));
listen("vpn-log", ({ payload }) => {
  if (liveLog && liveLog.name === payload.name) {
    liveLog.el.textContent += (liveLog.el.textContent ? "\n" : "") + payload.line;
    liveLog.el.scrollTop = liveLog.el.scrollHeight;
  }
});

// ---------- start ----------
(async () => {
  settings = await invoke("get_settings");
  setLang(settings.language);
  translateTree(document.body);
  applyTheme();
  await refresh();
  bindSettings();
  runCheck();
  invoke("kill_switch_status").then(setKill);
  invoke("app_version").then((v) => ($("#about-version").textContent = "Version " + v));
  if (settings.check_updates) setTimeout(() => checkForUpdate({ manual: false }), 1500);
  $("#s-dir").textContent = await invoke("config_dir");
  invoke("openvpn_version").then((v) => ($("#s-version").textContent = v));
  if (settings.autoconnect && info(settings.autoconnect)) toggle(settings.autoconnect);
})();
