// Runs the real ui/app.js in a headless DOM (jsdom) with a stubbed Tauri backend and checks the main flows.
//   npm run test:ui
import { JSDOM } from "jsdom";
import { readFileSync } from "node:fs";
const UI = new URL("../ui/", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
let failed = 0;
const ok = (c, m) => { console.log((c ? "ok   " : "FAIL ") + m); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function boot(settingsOverride = {}) {
  const dom = new JSDOM(readFileSync(UI + "index.html", "utf8"), { runScripts: "outside-only", pretendToBeVisual: true,
    url: "http://localhost/", beforeParse(w) { w.navigator.clipboard = { writeText: async () => {} }; } });
  const w = dom.window;
  const calls = [], handlers = {};
  const profiles = [
    { name: "Berlin", path: "/x/Berlin.ovpn", kind: "OpenVPN", state: "Connected", needs_auth: false },
    { name: "Home WG", path: "/x/wg.conf", kind: "WireGuard", state: "Disconnected", needs_auth: false },
  ];
  const settings = { theme: "dark", autoconnect: "", disconnect_on_quit: true, confirm_disconnect: false, openvpn_bin: "openvpn",
    extra_args: "", check_updates: false, update_repo: "", skipped_version: "", close_to_tray: false, auto_reconnect: true,
    dns_helper: true, language: "en", ...settingsOverride };
  const answers = {
    list: profiles, get_settings: settings, set_settings: null, openvpn_version: "OpenVPN 2.6", config_dir: "/cfg", app_version: "1.0.0",
    check_requirements: [{ id: "openvpn", label: "OpenVPN", ok: false, detail: "", hint: "Install it", needed_for: ".ovpn", optional: false },
                         { id: "dns", label: "DNS helper", ok: false, detail: "", hint: "Install helper", needed_for: "DNS", optional: true }],
    kill_switch_status: false, get_autostart: false, set_autostart: null, get_stats: { bytes_in: 2048, bytes_out: 4096, tunnel_ip: "10.8.0.6", server_ip: "203.0.113.7", since: Math.floor(Date.now() / 1000) - 75, handshake: Math.floor(Date.now() / 1000) - 12 },
    get_opts: { pre_connect: "echo hi", post_connect: "", pre_disconnect: "", post_disconnect: "", kill_switch: true, folder: "Work", split_routes: "10.0.0.0/8", saved_login: false },
    get_log: ["line one", "line two"], create_profile: { name: "New", warnings: [] }, import_url: { name: "Linked", warnings: [] },
    wg_genkey: { private_key: "PRIV", public_key: "PUB" }, save_login: null, save_key_passphrase: null, forget_login: null, diagnostics: "DIAG TEXT", export_backup: 2, import_backup: ["Restored one"], set_opts: null, connect: null, disconnect: null, remove_kill_switch: null,
  };
  w.__TAURI__ = {
    core: { invoke: async (cmd, args) => { calls.push([cmd, args]); if (!(cmd in answers)) throw "unknown command " + cmd; return answers[cmd]; } },
    event: { listen: async (ev, fn) => { (handlers[ev] ||= []).push(fn); return () => {}; } },
    dialog: { open: async () => "/picked/file.ovpn", save: async () => "/picked/backup.fldbk" },
  };
  w.eval(readFileSync(UI + "i18n.js", "utf8") + "\n" + readFileSync(UI + "app.js", "utf8"));
  await sleep(80);
  return { w, d: w.document, calls, handlers, answers };
}

// ---- 1. start up: list, statuses, banner, optional requirement ----
let { w, d, calls, handlers } = await boot();
const rows = [...d.querySelectorAll(".item")];
ok(rows.length === 2, "two connections listed");
ok(rows[0].textContent.includes("Connected") && rows[0].querySelector(".lock.on"), "connected row has the green lock");
ok(rows[1].textContent.includes("WireGuard"), "WireGuard tag shown");
ok(!d.querySelector("#banner").classList.contains("hidden") && d.querySelector("#banner").textContent.includes("OpenVPN") && !d.querySelector("#banner").textContent.includes("DNS"), "banner lists only the required missing tool");
ok(d.querySelector("#reqs").textContent.includes("DNS helper"), "optional requirement still shown in the system check");

// ---- 2. + menu entries ----
d.querySelector("#btn-add").click();
const menuTexts = [...d.querySelectorAll("#menu div")].map((x) => x.textContent);
ok(["Import from file…", "Import from link…", "Paste configuration…", "New WireGuard connection…", "New OpenVPN connection…"].every((x) => menuTexts.includes(x)), "+ menu has all five entries");

// ---- 3. new WireGuard form builds a correct config ----
[...d.querySelectorAll("#menu div")].find((x) => x.textContent.startsWith("New WireGuard")).click();
const set = (id, v) => (d.querySelector(id).value = v);
d.querySelector("#w-gen").click(); await sleep(20);
ok(d.querySelector("#w-priv").value === "PRIV" && d.querySelector("#w-mypub").value === "PUB", "Generate fills the key pair");
set("#w-name", "Office"); set("#w-addr", "10.0.0.2/32"); set("#w-pub", "SERVERPUB"); set("#w-end", "vpn.example.com:51820");
d.querySelector("#d-ok").click(); await sleep(30);
const created = calls.find((c) => c[0] === "create_profile");
ok(created && created[1].name === "Office", "create_profile called with the name");
const text = created?.[1].text ?? "";
ok(text.startsWith("[Interface]\nPrivateKey = PRIV\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = SERVERPUB\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25"), "WireGuard text is well-formed (no DNS/PSK lines when empty)");
ok(!text.includes("DNS =") && !text.includes("PresharedKey"), "optional fields are left out when empty");
ok(d.querySelector("#overlay").classList.contains("hidden"), "dialog closed after creating");

// ---- 4. options dialog loads and saves ----
d.querySelector(".item").click();
d.querySelector(".item").dispatchEvent(new w.MouseEvent("contextmenu", { bubbles: true, clientX: 5, clientY: 5 }));
const ctx = [...d.querySelectorAll("#menu div")].map((x) => x.textContent);
ok(["Disconnect", "Edit", "Duplicate", "Delete", "Options…", "Details…", "Connection Log…"].every((x) => ctx.includes(x)), "context menu (connected row) has all entries");
[...d.querySelectorAll("#menu div")].find((x) => x.textContent === "Options…").click(); await sleep(30);
ok(d.querySelector("#o-pre-c")?.value === "echo hi" && d.querySelector("#o-ks").checked, "options dialog shows saved scripts and kill switch");
set("#o-post-c", "notify-send up");
d.querySelector("#d-ok").click(); await sleep(20);
const saved = calls.filter((c) => c[0] === "set_opts").pop();
ok(saved && saved[1].opts.post_connect === "notify-send up" && saved[1].opts.kill_switch === true, "set_opts saves all fields");

// ---- 5. details with live stats ----
d.querySelector(".item").dispatchEvent(new w.MouseEvent("contextmenu", { bubbles: true, clientX: 5, clientY: 5 }));
[...d.querySelectorAll("#menu div")].find((x) => x.textContent === "Details…").click(); await sleep(40);
const det = d.querySelector("#det").textContent;
ok(det.includes("Tunnel IP:   10.8.0.6") && det.includes("Downloaded:  2.0 KB") && det.includes("Uploaded:    4.0 KB") && /Connected:   00:01:1\d/.test(det), "details show tunnel IP, traffic and duration");
ok(/Handshake:   1\d s ago \(/.test(det), "details show the latest handshake");

// "Connected, no handshake" next to the state of a WireGuard row
{
  const now = Math.floor(Date.now() / 1000);
  handlers["vpn-state"][0]({ payload: { name: "Home WG", state: "Connected" } });
  const note = () => [...d.querySelectorAll(".item")].find((r) => r.textContent.includes("Home WG")).querySelector(".status").textContent;
  const wg = (hs) => handlers["vpn-stats"][0]({ payload: { name: "Home WG", stats: { bytes_in: 0, bytes_out: 0, tunnel_ip: "", server_ip: "", since: now, handshake: hs } } });
  wg(now - 20); ok(note() === "Connected", "recent handshake: nothing next to Connected");
  wg(now - 400); ok(/^Connected, no handshake for 7 min$/.test(note()), "old handshake: \"no handshake for 7 min\" (" + note() + ")");
  wg(now - 5); ok(note() === "Connected", "a new handshake removes the note");
  wg(0); ok(note() === "Connected", "no handshake yet: not shown during the first seconds");
  const berlin = [...d.querySelectorAll(".item")].find((r) => r.textContent.includes("Berlin")).querySelector(".status").textContent;
  ok(berlin === "Connected", "OpenVPN rows never get the note");
  handlers["vpn-state"][0]({ payload: { name: "Home WG", state: "Disconnected" } });
}
handlers["vpn-stats"][0]({ payload: { name: "Berlin", stats: { bytes_in: 5 * 1048576, bytes_out: 0, tunnel_ip: "10.8.0.6", server_ip: "203.0.113.7", since: Math.floor(Date.now() / 1000) - 3700 } } });
ok(d.querySelector("#det").textContent.includes("5.0 MB") && d.querySelector("#det").textContent.includes("01:01:"), "a vpn-stats event updates the open details");
d.querySelector("#d-ok").click();

// ---- 6. kill switch banner ----
handlers["killswitch"][0]({ payload: { active: true } });
ok(!d.querySelector("#ks-banner").classList.contains("hidden"), "kill switch banner appears on the event");
handlers["killswitch"][0]({ payload: { active: false } });
ok(d.querySelector("#ks-banner").classList.contains("hidden"), "…and disappears");

// ---- 7. log dialog copy, import link, tray events, keyboard ----
d.querySelector(".item").dispatchEvent(new w.MouseEvent("contextmenu", { bubbles: true, clientX: 5, clientY: 5 }));
[...d.querySelectorAll("#menu div")].find((x) => x.textContent === "Connection Log…").click(); await sleep(30);
ok(d.querySelector("#log").textContent === "line one\nline two", "log dialog shows the log");
d.querySelector("#d-copy").click(); await sleep(10);
ok(d.querySelector("#toast").textContent === "Copied" && d.querySelector("#toast").classList.contains("ok"), "Copy log toasts success");
d.querySelector("#d-ok").click();
handlers["app-error"][0]({ payload: { message: "boom" } });
ok(d.querySelector("#toast").textContent === "boom" && !d.querySelector("#toast").classList.contains("ok"), "app-error from the tray shows an error toast");
calls.length = 0;
d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter", bubbles: true })); await sleep(20);
ok(calls.some((c) => c[0] === "connect" && c[1].name === "Home WG"), "Down + Enter connects the next connection");

// ---- 8. general / advanced settings persist ----
d.querySelector('.tab[data-page="general"]').click();
d.querySelector("#s-tray").checked = true; d.querySelector("#s-tray").dispatchEvent(new w.Event("change"));
await sleep(10);
const ss = calls.filter((c) => c[0] === "set_settings").pop();
ok(ss && ss[1].settings.close_to_tray === true && ss[1].settings.auto_reconnect === true, "tray setting saved, other settings kept");

// ---- 9. Czech ----
({ w, d } = await boot({ language: "cs" }));
ok(d.querySelector(".tab[data-page=connections]").textContent.includes("Připojení"), "Czech: tab label");
ok(d.querySelector(".item .status").textContent === "Připojeno", "Czech: status text");
d.querySelector("#btn-add").click();
ok([...d.querySelectorAll("#menu div")].some((x) => x.textContent === "Importovat ze souboru…"), "Czech: menu entry");
ok(d.querySelector("#s-lang").value === "cs", "language selector shows Čeština");

// ---- 10. folders, search, keychain, graph, options, backup, diagnostics ----
{
  const many = ["Alpha", "Berlin", "Cairo", "Delta", "Echo", "Foxtrot"].map((n, i) => ({ name: n, path: "/x/" + n + ".ovpn", kind: "OpenVPN",
    state: i === 1 ? "Connected" : "Disconnected", needs_auth: i === 2, folder: i >= 3 ? "Work" : "", saved_login: false }));
  const b = await boot();
  b.answers.list = many;
  b.handlers["auth-failed"][0]({ payload: { name: "Cairo" } }); await sleep(30);
  const bd = b.d;
  ok(bd.querySelector("#search") && !bd.querySelector("#search").classList.contains("hidden"), "search box appears with 6+ connections");
  ok(bd.querySelectorAll(".folder").length === 1 && bd.querySelectorAll(".item.in-folder").length === 3, "connections with a folder are grouped under it");
  bd.querySelector(".folder").click();
  ok(bd.querySelectorAll(".item.in-folder").length === 0, "clicking a folder collapses it");
  bd.querySelector("#search").value = "echo"; bd.querySelector("#search").dispatchEvent(new b.w.Event("input"));
  ok(bd.querySelectorAll(".item").length === 1 && bd.querySelector(".item .name").textContent === "Echo", "search filters and opens collapsed folders");
  bd.querySelector("#search").value = ""; bd.querySelector("#search").dispatchEvent(new b.w.Event("input"));

  // keychain: remember checkbox saves the login before connecting
  [...bd.querySelectorAll(".item")].find((r) => r.textContent.includes("Cairo")).dispatchEvent(new b.w.MouseEvent("dblclick", { bubbles: true })); await sleep(10);
  bd.querySelector("#remember").checked = true; bd.querySelector("#u").value = "al"; bd.querySelector("#p").value = "pw";
  b.calls.length = 0; bd.querySelector("#d-ok").click(); await sleep(30);
  const order = b.calls.map((c) => c[0]);
  ok(order.indexOf("save_login") !== -1 && order.indexOf("save_login") < order.indexOf("connect"), "remembered login is saved to the keychain, then used to connect");
  // a saved login skips the dialog
  b.answers.list = many.map((m) => (m.name === "Cairo" ? { ...m, saved_login: true } : m));
  b.handlers["auth-failed"][0]({ payload: {} }); await sleep(30);
  b.calls.length = 0;
  [...bd.querySelectorAll(".item")].find((r) => r.textContent.includes("Cairo")).dispatchEvent(new b.w.MouseEvent("dblclick", { bubbles: true })); await sleep(20);
  ok(!bd.querySelector("#u") && b.calls.some((c) => c[0] === "connect" && c[1].name === "Cairo" && !c[1].username), "saved login: no prompt, connects straight away");

  // encrypted private key: asks for the passphrase and sends it on connect
  b.answers.list = many.map((m) => (m.name === "Alpha" ? { ...m, needs_key: true, saved_key: false } : m));
  b.handlers["auth-failed"][0]({ payload: {} }); await sleep(30);
  b.calls.length = 0;
  [...bd.querySelectorAll(".item")].find((r) => r.textContent.includes("Alpha")).dispatchEvent(new b.w.MouseEvent("dblclick", { bubbles: true })); await sleep(20);
  ok(bd.querySelector("#k") && !bd.querySelector("#u"), "encrypted key: asks only for the key passphrase");
  const ev = new b.w.KeyboardEvent("keydown", { key: "a", bubbles: true, cancelable: true });
  bd.querySelector("#k").dispatchEvent(ev);
  ok(!ev.defaultPrevented, "typing a letter in the passphrase field is not cancelled");
  bd.querySelector("#k").value = "s3cr3t"; bd.querySelector("#remember").checked = true; bd.querySelector("#d-ok").click(); await sleep(30);
  ok(b.calls.some((c) => c[0] === "save_key_passphrase" && c[1].passphrase === "s3cr3t") && b.calls.some((c) => c[0] === "connect" && c[1].keyPassphrase === "s3cr3t"), "passphrase is saved and passed to connect");

  // traffic graph: two stats events -> a line in the details dialog
  const stat = (i, o) => ({ payload: { name: "Berlin", stats: { bytes_in: i, bytes_out: o, tunnel_ip: "", server_ip: "", since: 0 } } });
  for (let i = 0; i < 4; i++) { b.handlers["vpn-stats"][0](stat(i * 5000, i * 1000)); await sleep(12); }
  [...bd.querySelectorAll(".item")].find((r) => r.textContent.includes("Berlin")).click();
  bd.querySelector("#btn-gear").click();
  [...bd.querySelectorAll("#menu div")].find((x) => x.textContent === "Details…").click(); await sleep(30);
  ok(bd.querySelector("#graph") && bd.querySelector("#graph polyline.rx"), "details dialog draws the traffic graph");
  ok(bd.querySelector(".item .spark, .item svg"), "connected row shows a sparkline");
  bd.querySelector("#d-ok").click();

  // options carry folder and routes
  bd.querySelector("#btn-gear").click();
  [...bd.querySelectorAll("#menu div")].find((x) => x.textContent === "Options…").click(); await sleep(20);
  ok(bd.querySelector("#o-folder").value === "Work" && bd.querySelector("#o-routes").value === "10.0.0.0/8", "options show folder and routes");
  bd.querySelector("#o-routes").value = "192.168.0.0/16"; b.calls.length = 0; bd.querySelector("#d-ok").click(); await sleep(20);
  const so = b.calls.find((c) => c[0] === "set_opts");
  ok(so && so[1].opts.split_routes === "192.168.0.0/16" && so[1].opts.folder === "Work", "options save folder and routes");

  // hint toast, diagnostics, backup, wifi/notification settings
  b.handlers["vpn-hint"][0]({ payload: { name: "Berlin", hint: "The server rejected your username or password." } });
  ok(bd.querySelector("#toast").textContent.includes("rejected your username"), "plain-language hint is shown");
  bd.querySelector("#btn-diag").click(); await sleep(20);
  ok(bd.querySelector("#toast").textContent.includes("Diagnostics copied"), "Copy diagnostics works");
  bd.querySelector("#btn-backup").click(); await sleep(20);
  bd.querySelector("#bk-pw").value = "longenough"; b.calls.length = 0; bd.querySelector("#d-ok").click(); await sleep(20);
  ok(b.calls.some((c) => c[0] === "export_backup" && c[1].password === "longenough" && c[1].path === "/picked/backup.fldbk"), "backup sends path and password");
  bd.querySelector("#btn-restore").click(); await sleep(20);
  bd.querySelector("#bk-pw").value = "longenough"; b.calls.length = 0; bd.querySelector("#d-ok").click(); await sleep(30);
  ok(b.calls.some((c) => c[0] === "import_backup"), "restore calls the backend");
  bd.querySelector("#s-wifi").checked = true; bd.querySelector("#s-wifi").dispatchEvent(new b.w.Event("change"));
  bd.querySelector("#s-trusted").value = "Home"; bd.querySelector("#s-trusted").dispatchEvent(new b.w.Event("change")); await sleep(10);
  const sw = b.calls.filter((c) => c[0] === "set_settings").pop();
  ok(sw && sw[1].settings.wifi_rules === true && sw[1].settings.trusted_networks === "Home", "wifi rules saved");

}

console.log(failed ? `\n${failed} FAILED` : "\nall UI checks passed");
process.exit(failed ? 1 : 0);
