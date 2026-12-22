//! Process control for OpenVPN and WireGuard, with per-OS privilege elevation.
//!
//! OpenVPN: launched elevated with `--log <file>` and `--management`. A monitor thread
//! tails the log and talks to the management port (state updates, clean SIGTERM).
//! WireGuard: `wg-quick up/down` (Linux/macOS) or `wireguard.exe` tunnel services (Windows).
use crate::{hints, killswitch, opts::{self, ProfileOpts}, routes, secrets, store::{self, Settings}};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager as _};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// What started OpenVPN: a process of ours (pkexec / osascript / powershell), or, on Linux, a job in the one
/// administrator helper (so the password is asked once per session).
pub enum Launcher {
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    Proc(Child),
    #[cfg(target_os = "linux")]
    Job(Arc<crate::helper::Job>, u16),
}

impl Launcher {
    /// Some(success) once it has ended.
    fn try_exit(&mut self) -> Option<bool> {
        match self {
            Launcher::Proc(c) => c.try_wait().ok().flatten().map(|s| s.success()),
            #[cfg(target_os = "linux")]
            Launcher::Job(j, _) => j.exit_code().map(|c| c == 0),
        }
    }
    fn kill(&mut self) {
        match self {
            Launcher::Proc(c) => {
                let _ = c.kill();
            }
            #[cfg(target_os = "linux")]
            Launcher::Job(_, port) => {
                // by its (unique) management port: the helper cannot be asked for a pid
                let cmd = crate::helper::command("pkill", &["-TERM".into(), "-f".into(), format!("management 127.0.0.1 {port}")]);
                let _ = crate::helper::output(&cmd);
            }
        }
    }
}

pub struct Conn {
    stream: Arc<Mutex<Option<TcpStream>>>,
    child: Arc<Mutex<Option<Launcher>>>,
    /// set when the person asked to disconnect (so a dropped link is told apart from a stop)
    stop: Arc<AtomicBool>,
    /// Some((config copy, interface name)) for WireGuard
    wg: Option<(PathBuf, String)>,
}

#[derive(Default)]
pub struct Manager {
    pub conns: Mutex<HashMap<String, Conn>>,
    pub states: Mutex<HashMap<String, String>>,
    pub logs: Mutex<HashMap<String, Vec<String>>>,
    pub opts: Mutex<HashMap<String, ProfileOpts>>,
    pub stats: Mutex<HashMap<String, Stats>>,
    /// connections waiting to reconnect that the person cancelled meanwhile
    pub cancel_reconnect: Mutex<HashSet<String>>,
    /// connections started by the Wi-Fi rules (only those are disconnected by them)
    pub auto_started: Mutex<HashSet<String>>,
    /// disconnects the person asked for (no "connection lost" notification)
    pub quiet: Mutex<HashSet<String>>,
    pub last_hint: Mutex<HashMap<String, String>>,
    /// private-key passphrases for the next/current connection (memory only, never written to disk)
    pub keypass: Mutex<HashMap<String, String>>,
    pub ks_active: AtomicBool,
}

#[derive(serde::Serialize, Clone, Default, Debug)]
pub struct Stats {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub tunnel_ip: String,
    pub server_ip: String,
    /// unix seconds when the connection came up
    pub since: u64,
    /// unix seconds of the latest handshake with the server. WireGuard: read from `wg show` (Linux only: it needs the
    /// administrator helper); `Some(0)` = none yet. OpenVPN: the latest TLS handshake seen in the log (the first one
    /// and every renegotiation). `None` = not known / not available here.
    pub handshake: Option<u64>,
}

/// `wg show <iface> dump` → (latest handshake of any peer in unix seconds (0 = never), bytes received, bytes sent,
/// endpoint). The first line is the interface, every other line a peer:
/// `public-key  preshared-key  endpoint  allowed-ips  latest-handshake  rx  tx  keepalive`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_wg_dump(text: &str) -> (u64, u64, u64, String) {
    let (mut hs, mut rx, mut tx, mut ep) = (0u64, 0u64, 0u64, String::new());
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 7 {
            continue;
        }
        hs = hs.max(f[4].parse().unwrap_or(0));
        rx += f[5].parse().unwrap_or(0);
        tx += f[6].parse().unwrap_or(0);
        if ep.is_empty() && f[2] != "(none)" {
            ep = f[2].rsplit_once(':').map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']').to_string()).unwrap_or_default();
        }
    }
    (hs, rx, tx, ep)
}

/// While a WireGuard connection is up, reads its handshake time and traffic from `wg show` every few seconds.
/// Linux only: `wg show` needs root, which the session's one administrator helper has (no extra prompt); on macOS and
/// Windows it would ask for the password at every reading.
#[cfg(target_os = "linux")]
fn watch_wg(app: AppHandle, mgr: Arc<Manager>, name: String, iface: String) {
    thread::spawn(move || {
        let bin = resolve_tool("", "wg", &["/usr/bin/wg", "/usr/local/bin/wg"]);
        thread::sleep(Duration::from_millis(800));
        loop {
            let up = mgr.states.lock().unwrap().get(&name).is_some_and(|s| s == "Connected") && mgr.conns.lock().unwrap().contains_key(&name);
            if !up {
                break;
            }
            let Ok(o) = elevated_output(&bin, &["show".into(), iface.clone(), "dump".into()]) else { break };
            if o.status.success() {
                let (hs, rx, tx, ep) = parse_wg_dump(&String::from_utf8_lossy(&o.stdout));
                let snapshot = {
                    let mut all = mgr.stats.lock().unwrap();
                    let Some(st) = all.get_mut(&name) else { break };
                    st.handshake = Some(hs);
                    st.bytes_in = rx;
                    st.bytes_out = tx;
                    if st.server_ip.is_empty() {
                        st.server_ip = ep;
                    }
                    st.clone()
                };
                let _ = app.emit("vpn-stats", json!({ "name": name, "stats": snapshot }));
            }
            thread::sleep(Duration::from_secs(5));
        }
    });
}

// ---------- events ----------

fn set_state(app: &AppHandle, mgr: &Manager, name: &str, state: &str) {
    let prev = mgr.states.lock().unwrap().insert(name.into(), state.into());
    let _ = app.emit("vpn-state", json!({ "name": name, "state": state }));
    crate::tray::refresh(app);
    notify_change(app, mgr, name, prev.as_deref(), state);
}

/// A desktop notification, unless they are off or the window is in front anyway.
pub fn notify(app: &AppHandle, title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    let Some(state) = app.try_state::<crate::AppState>() else { return };
    if !state.settings.lock().unwrap().notifications {
        return;
    }
    if app.get_webview_window("main").is_some_and(|w| w.is_focused().unwrap_or(false)) {
        return;
    }
    let _ = app.notification().builder().title(title).body(body).show();
}

fn notify_change(app: &AppHandle, mgr: &Manager, name: &str, prev: Option<&str>, new: &str) {
    if prev == Some(new) {
        return;
    }
    let asked = new == "Disconnected" && mgr.quiet.lock().unwrap().remove(name);
    match new {
        "Connected" => notify(app, "Connected", &format!("{name} is connected")),
        "Reconnecting" => notify(app, "Connection lost", &format!("{name} dropped. Trying to reconnect…")),
        "Disconnected" if matches!(prev, Some("Connected" | "Reconnecting")) && !asked => {
            notify(app, "Disconnected", &format!("{name} is no longer connected"))
        }
        _ => {}
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Runs the connection's script for `phase` (pre_connect, post_connect, …), logging its output.
fn hook(app: &AppHandle, mgr: &Manager, name: &str, phase: &str) -> Result<(), String> {
    let script = {
        let all = mgr.opts.lock().unwrap();
        let Some(o) = all.get(name) else { return Ok(()) };
        match phase {
            "pre_connect" => o.pre_connect.clone(),
            "post_connect" => o.post_connect.clone(),
            "pre_disconnect" => o.pre_disconnect.clone(),
            "post_disconnect" => o.post_disconnect.clone(),
            _ => String::new(),
        }
    };
    if script.trim().is_empty() {
        return Ok(());
    }
    push_log(app, mgr, name, &format!("[{phase}] running your script"));
    let st = mgr.stats.lock().unwrap().get(name).cloned().unwrap_or_default();
    let env = [
        ("FLUIDITY_NAME", name.to_string()),
        ("FLUIDITY_EVENT", phase.to_string()),
        ("FLUIDITY_TUNNEL_IP", st.tunnel_ip),
        ("FLUIDITY_SERVER_IP", st.server_ip),
    ];
    opts::run_script(&script, &env, |l| push_log(app, mgr, name, &format!("[{phase}] {l}")))
}

/// Puts a keychain-stored key passphrase into memory for the connection that is about to start.
pub fn load_saved_key(mgr: &Manager, name: &str) {
    mgr.keypass.lock().unwrap().remove(name);
    if mgr.opts.lock().unwrap().get(name).is_some_and(|o| o.saved_key) {
        if let Some((_, p)) = secrets::load(&format!("{name}#key")) {
            mgr.keypass.lock().unwrap().insert(name.into(), p);
        }
    }
}

fn routes_for(mgr: &Manager, name: &str) -> Result<Vec<routes::Cidr>, String> {
    let text = mgr.opts.lock().unwrap().get(name).map(|o| o.split_routes.clone()).unwrap_or_default();
    routes::parse_routes(&text).map_err(|e| format!("Only-these-networks list: {e}"))
}

fn kill_switch_wanted(mgr: &Manager, name: &str) -> bool {
    mgr.opts.lock().unwrap().get(name).is_some_and(|o| o.kill_switch && o.split_routes.trim().is_empty())
}

fn set_ks_active(app: &AppHandle, mgr: &Manager, active: bool) {
    mgr.ks_active.store(active, Ordering::SeqCst);
    let _ = app.emit("killswitch", json!({ "active": active }));
}

/// Removes the kill-switch firewall rules (also behind Advanced → "Remove kill-switch rules").
pub fn remove_killswitch(app: &AppHandle, mgr: &Manager) -> Result<(), String> {
    killswitch::remove()?;
    set_ks_active(app, mgr, false);
    Ok(())
}

fn push_log(app: &AppHandle, mgr: &Manager, name: &str, line: &str) {
    store_log(app, mgr, name, line);
    // OpenVPN prints this for every TLS handshake (the first and each renegotiation): the time of the latest one
    if line.contains("VERIFY OK: depth=0") {
        let snapshot = {
            let mut all = mgr.stats.lock().unwrap();
            let st = all.entry(name.to_string()).or_default();
            st.handshake = Some(now_secs());
            st.clone()
        };
        let _ = app.emit("vpn-stats", json!({ "name": name, "stats": snapshot }));
    }
    if line.contains("AUTH_FAILED") {
        // a saved login that the server rejects is forgotten, so it is not tried again and again
        if let Some(state) = app.try_state::<crate::AppState>() {
            let had = state.mgr.opts.lock().unwrap().get(name).is_some_and(|o| o.saved_login);
            if had {
                secrets::forget(name);
                if let Some(o) = state.mgr.opts.lock().unwrap().get_mut(name) {
                    o.saved_login = false;
                }
                let _ = state.save_opts();
            }
        }
        let _ = app.emit("auth-failed", json!({ "name": name }));
    }
    if let Some(hint) = hints::explain(line) {
        let fresh = mgr.last_hint.lock().unwrap().insert(name.into(), hint.into()).as_deref() != Some(hint);
        if fresh {
            store_log(app, mgr, name, &format!("[hint] {hint}"));
            let _ = app.emit("vpn-hint", json!({ "name": name, "hint": hint }));
            notify(app, "Connection problem", hint);
        }
    }
}

fn store_log(app: &AppHandle, mgr: &Manager, name: &str, line: &str) {
    {
        let mut logs = mgr.logs.lock().unwrap();
        let v = logs.entry(name.into()).or_default();
        v.push(line.into());
        if v.len() > 3000 {
            v.drain(..1000);
        }
    }
    let _ = app.emit("vpn-log", json!({ "name": name, "line": line }));
}

// ---------- tool lookup & elevation ----------

/// Look a program up in PATH plus the sbin folders that are often missing from a user's PATH.
fn which(name: &str) -> Option<PathBuf> {
    let exe = if cfg!(windows) && !name.ends_with(".exe") { format!("{name}.exe") } else { name.to_string() };
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for extra in ["/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/local/bin", "/opt/homebrew/bin", "/opt/homebrew/sbin"] {
        dirs.push(PathBuf::from(extra));
    }
    dirs.into_iter().map(|d| d.join(&exe)).find(|p| p.is_file())
}

fn resolve_tool(setting: &str, name: &str, candidates: &[&str]) -> String {
    if !setting.is_empty() && setting != name {
        return setting.into();
    }
    candidates
        .iter()
        .find(|c| Path::new(c).exists())
        .map(|c| c.to_string())
        .or_else(|| which(name).map(|p| p.to_string_lossy().to_string()))
        .unwrap_or_else(|| name.into())
}

fn tool_exists(path_or_name: &str) -> bool {
    let p = Path::new(path_or_name);
    if p.components().count() > 1 { p.is_file() } else { which(path_or_name).is_some() }
}

fn openvpn_bin(s: &Settings) -> String {
    resolve_tool(
        &s.openvpn_bin,
        "openvpn",
        &[
            r"C:\Program Files\OpenVPN\bin\openvpn.exe",
            "/opt/homebrew/sbin/openvpn",
            "/usr/local/sbin/openvpn",
            "/opt/homebrew/bin/openvpn",
        ],
    )
}

#[cfg(target_os = "macos")]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Build a command that runs `bin args…` with administrator rights.
/// `wait`: block until the program finishes (false = launch and detach where the OS allows).
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn elevated(bin: &str, args: &[String], wait: bool) -> Command {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = format!(
            "{} {}",
            sh_quote(bin),
            args.iter().map(|a| sh_quote(a)).collect::<Vec<_>>().join(" ")
        );
        if !wait {
            cmd.push_str(" >/dev/null 2>&1 &");
        }
        let esc = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        let mut c = Command::new("osascript");
        c.arg("-e")
            .arg(format!("do shell script \"{esc}\" with administrator privileges"));
        let _ = wait;
        c
    }
    #[cfg(windows)]
    {
        let arglist = args
            .iter()
            .map(|a| format!("\"{}\"", a.replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join(" ");
        let ps = format!(
            "$ErrorActionPreference='Stop'; $p = Start-Process -FilePath '{}' -ArgumentList '{}' \
             -Verb RunAs -WindowStyle Hidden {} ; {}",
            bin.replace('\'', "''"),
            arglist.replace('\'', "''"),
            if wait { "-Wait -PassThru" } else { "-PassThru" },
            if wait { "exit $p.ExitCode" } else { "exit 0" },
        );
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command", &ps]);
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        c
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = wait;
        let mut c = Command::new("pkexec");
        c.arg(bin).args(args);
        c
    }
}

/// Runs `bin args…` as administrator and waits. On Linux this goes through the session's one helper (the password is
/// asked once); elsewhere each call asks.
pub(crate) fn elevated_output(bin: &str, args: &[String]) -> std::io::Result<std::process::Output> {
    #[cfg(target_os = "linux")]
    {
        crate::helper::output(&crate::helper::command(bin, args)).map_err(std::io::Error::other)
    }
    #[cfg(not(target_os = "linux"))]
    {
        elevated(bin, args, true).output()
    }
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn pipe_lines<R: Read + Send + 'static>(
    r: R,
    app: AppHandle,
    mgr: Arc<Manager>,
    name: String,
) {
    thread::spawn(move || {
        for line in BufReader::new(r).lines().map_while(Result::ok) {
            push_log(&app, &mgr, &name, &line);
        }
    });
}

// ---------- public API ----------

pub fn connect(
    app: &AppHandle,
    mgr: &Arc<Manager>,
    dir: &Path,
    name: &str,
    path: &str,
    creds: Option<(String, String)>,
    settings: &Settings,
) -> Result<(), String> {
    if mgr.conns.lock().unwrap().contains_key(name) {
        return Err("already connected or connecting".into());
    }
    let wg = store::is_wireguard(path);
    if let Some(missing) = check(settings)
        .into_iter()
        .find(|r| !r.ok && (r.id == "elevation" || r.id == if wg { "wireguard" } else { "openvpn" }))
    {
        return Err(format!("{} is not installed. {}", missing.label, missing.hint));
    }
    if !wg {
        // OpenVPN would otherwise sit silently waiting on a console that does not exist
        if store::needs_auth(path) && creds.is_none() {
            return Err("This connection needs a username and password: sign in.".into());
        }
        if store::needs_key_pass(path) && !mgr.keypass.lock().unwrap().contains_key(name) {
            return Err("This connection's private key is password-protected: enter its passphrase.".into());
        }
    }
    mgr.logs.lock().unwrap().insert(name.into(), Vec::new());
    mgr.last_hint.lock().unwrap().remove(name);
    if let Err(e) = hook(app, mgr, name, "pre_connect") {
        return Err(format!("Before-connect script failed: {e}"));
    }
    if wg {
        connect_wg(app, mgr, dir, name, path)
    } else {
        connect_ovpn(app, mgr, dir, name, path, creds, settings, 0)
    }
}

pub fn disconnect(app: &AppHandle, mgr: &Arc<Manager>, name: &str, blocking: bool) {
    enum Act {
        Ovpn(Arc<Mutex<Option<TcpStream>>>, Arc<Mutex<Option<Launcher>>>),
        Wg(PathBuf, String),
    }
    let act = match mgr.conns.lock().unwrap().get(name) {
        Some(c) => {
            c.stop.store(true, Ordering::SeqCst);
            mgr.quiet.lock().unwrap().insert(name.into());
            mgr.auto_started.lock().unwrap().remove(name);
            match &c.wg {
                Some((cfg, iface)) => Act::Wg(cfg.clone(), iface.clone()),
                None => Act::Ovpn(c.stream.clone(), c.child.clone()),
            }
        }
        None => {
            // waiting to reconnect: cancel that
            if mgr.states.lock().unwrap().get(name).is_some_and(|s| s == "Reconnecting") {
                mgr.cancel_reconnect.lock().unwrap().insert(name.into());
                mgr.quiet.lock().unwrap().insert(name.into());
                set_state(app, mgr, name, "Disconnected");
                if mgr.ks_active.load(Ordering::SeqCst) {
                    let _ = remove_killswitch(app, mgr);
                }
            }
            return;
        }
    };
    if let Err(e) = hook(app, mgr, name, "pre_disconnect") {
        push_log(app, mgr, name, &format!("[pre_disconnect] {e}"));
    }
    match act {
        Act::Ovpn(stream, child) => {
            let sent = stream
                .lock()
                .unwrap()
                .as_mut()
                .map(|s| s.write_all(b"signal SIGTERM\n").is_ok())
                .unwrap_or(false);
            if !sent {
                if let Some(ch) = child.lock().unwrap().as_mut() {
                    ch.kill();
                }
            }
        }
        Act::Wg(cfg, iface) => wg_run(app, mgr, name, "down", cfg, iface, blocking),
    }
}

pub fn disconnect_all(app: &AppHandle, mgr: &Arc<Manager>) {
    let names: Vec<String> = mgr.conns.lock().unwrap().keys().cloned().collect();
    for n in names {
        disconnect(app, mgr, &n, true);
    }
    thread::sleep(Duration::from_millis(400));
}

// ---------- OpenVPN ----------

#[allow(clippy::too_many_arguments)]
fn connect_ovpn(
    app: &AppHandle,
    mgr: &Arc<Manager>,
    dir: &Path,
    name: &str,
    path: &str,
    creds: Option<(String, String)>,
    settings: &Settings,
    attempt: u32,
) -> Result<(), String> {
    let port = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map_err(|e| e.to_string())?
        .port();
    let iface = store::iface_name(name);
    let logs_dir = dir.join("logs");
    fs::create_dir_all(&logs_dir).map_err(|e| e.to_string())?;
    let logfile = logs_dir.join(format!("{iface}.log"));
    File::create(&logfile).map_err(|e| e.to_string())?;
    make_world_writable(&logfile);

    let cfg = fs::canonicalize(path).map_err(|e| format!("config not found: {e}"))?;
    let cfg = strip_unc(&cfg);
    let cfg_dir = Path::new(&cfg).parent().map(|p| p.to_string_lossy().to_string());

    // --verb 3 comes first so a `verb` line in the config still wins; without one the log would stay silent
    let mut args: Vec<String> = vec!["--verb".into(), "3".into(), "--config".into(), cfg.clone()];
    if let Some(d) = cfg_dir {
        args.extend(["--cd".into(), d]);
    }
    args.extend([
        "--management".into(),
        "127.0.0.1".into(),
        port.to_string(),
        "--log".into(),
        logfile.to_string_lossy().to_string(),
    ]);

    // DNS from the VPN on Linux: use the systemd-resolved helper when it is installed and the
    // config does not bring its own `up` script.
    #[cfg(target_os = "linux")]
    {
        let helper = "/etc/openvpn/update-systemd-resolved";
        let own_up = fs::read_to_string(path).unwrap_or_default().lines().any(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            w.first().is_some_and(|d| matches!(*d, "up" | "down" | "script-security"))
        });
        if settings.dns_helper && !own_up && Path::new(helper).exists() {
            args.extend(
                ["--script-security", "2", "--up", helper, "--down", helper, "--down-pre"]
                    .map(String::from),
            );
        }
    }

    if mgr.keypass.lock().unwrap().contains_key(name) {
        // the passphrase is answered over the local management connection: not on a command line, not in a file
        args.push("--management-query-passwords".into());
    }
    let creds_for_retry = creds.clone();
    let mut credfile = None;
    if let Some((u, p)) = creds {
        let f = dir.join(format!("creds-{iface}.tmp"));
        write_private(&f, &format!("{u}\n{p}\n")).map_err(|e| e.to_string())?;
        args.extend(["--auth-user-pass".into(), f.to_string_lossy().to_string()]);
        credfile = Some(f);
    }
    args.extend(store::split_args(&settings.extra_args));

    // "only send these networks through the VPN": ignore the server's redirect-gateway, add just those routes
    let split = routes_for(mgr, name)?;
    if !split.is_empty() {
        args.extend(["--pull-filter", "ignore", "redirect-gateway"].map(String::from));
        for r in &split {
            args.extend(r.ovpn_args());
        }
    }

    set_state(app, mgr, name, "Connecting");
    #[cfg(target_os = "linux")]
    let child = {
        let cmd = crate::helper::command(&openvpn_bin(settings), &args);
        let (a2, m2, n2) = (app.clone(), mgr.clone(), name.to_string());
        let job = crate::helper::spawn(&cmd, Box::new(move |l| push_log(&a2, &m2, &n2, l))).map_err(|e| {
            set_state(app, mgr, name, "Disconnected");
            format!("could not start elevated openvpn: {e}")
        })?;
        Launcher::Job(job, port)
    };
    #[cfg(not(target_os = "linux"))]
    let child = {
        use std::process::Stdio;
        let mut cmd = elevated(&openvpn_bin(settings), &args, false);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            set_state(app, mgr, name, "Disconnected");
            format!("could not start elevated openvpn: {e}")
        })?;
        if let Some(o) = child.stdout.take() {
            pipe_lines(o, app.clone(), mgr.clone(), name.into());
        }
        if let Some(e) = child.stderr.take() {
            pipe_lines(e, app.clone(), mgr.clone(), name.into());
        }
        Launcher::Proc(child)
    };

    let stream = Arc::new(Mutex::new(None));
    let child = Arc::new(Mutex::new(Some(child)));
    let stop = Arc::new(AtomicBool::new(false));
    mgr.conns.lock().unwrap().insert(
        name.into(),
        Conn { stream: stream.clone(), child: child.clone(), stop: stop.clone(), wg: None },
    );

    let retry = Retry {
        dir: dir.to_path_buf(),
        path: path.to_string(),
        creds: creds_for_retry,
        settings: settings.clone(),
        attempt,
    };
    let (app, mgr, name) = (app.clone(), mgr.clone(), name.to_string());
    thread::spawn(move || monitor(app, mgr, name, port, logfile, child, stream, stop, credfile, retry));
    Ok(())
}

fn strip_unc(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r"\\?\").map(|x| x.to_string()).unwrap_or(s)
}

#[cfg(unix)]
fn make_world_writable(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o666));
}
#[cfg(not(unix))]
fn make_world_writable(_p: &Path) {}

fn write_private(p: &Path, text: &str) -> std::io::Result<()> {
    fs::write(p, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn tail_log(file: &Path, offset: &mut u64, pending: &mut String, mut emit: impl FnMut(&str)) {
    let Ok(mut f) = File::open(file) else { return };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len < *offset {
        *offset = 0; // truncated
    }
    if f.seek(SeekFrom::Start(*offset)).is_err() {
        return;
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_ok() {
        *offset += buf.len() as u64;
        pending.push_str(&String::from_utf8_lossy(&buf));
        while let Some(i) = pending.find('\n') {
            let line: String = pending.drain(..=i).collect();
            emit(line.trim_end());
        }
    }
}

fn mgmt_state(line: &str) -> Option<&'static str> {
    let l = line.trim();
    let body = l.strip_prefix(">STATE:").or_else(|| {
        let numeric = l.chars().next().is_some_and(|c| c.is_ascii_digit());
        (numeric && l.matches(',').count() >= 2).then_some(l)
    })?;
    match body.split(',').nth(1)? {
        "CONNECTED" => Some("Connected"),
        "RECONNECTING" => Some("Reconnecting"),
        "EXITING" => Some("Disconnecting"),
        "CONNECTING" | "WAIT" | "AUTH" | "GET_CONFIG" | "ASSIGN_IP" | "ADD_ROUTES" | "RESOLVE"
        | "TCP_CONNECT" => Some("Connecting"),
        _ => None,
    }
}

/// Everything needed to start the same OpenVPN connection again after an unexpected drop.
struct Retry {
    dir: PathBuf,
    path: String,
    creds: Option<(String, String)>,
    settings: Settings,
    attempt: u32,
}

fn mgmt_connected_ips(line: &str) -> Option<(String, String)> {
    let l = line.trim();
    let body = l.strip_prefix(">STATE:").unwrap_or(l);
    let f: Vec<&str> = body.split(',').collect();
    (f.get(1) == Some(&"CONNECTED")).then(|| (f.get(3).unwrap_or(&"").to_string(), f.get(4).unwrap_or(&"").to_string()))
}

fn mgmt_bytecount(line: &str) -> Option<(u64, u64)> {
    let (a, b) = line.trim().strip_prefix(">BYTECOUNT:")?.split_once(',')?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

#[allow(clippy::too_many_arguments)]
fn monitor(
    app: AppHandle,
    mgr: Arc<Manager>,
    name: String,
    port: u16,
    logfile: PathBuf,
    launcher: Arc<Mutex<Option<Launcher>>>,
    stream_slot: Arc<Mutex<Option<TcpStream>>>,
    stop: Arc<AtomicBool>,
    credfile: Option<PathBuf>,
    retry: Retry,
) {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let (mut offset, mut pending) = (0u64, String::new());
    let mut sock: Option<TcpStream> = None;
    let mut mbuf = String::new();
    let started = Instant::now();
    let mut mgmt_seen = false;
    let mut wiped = false;
    let mut was_connected = false;

    loop {
        tail_log(&logfile, &mut offset, &mut pending, |l| push_log(&app, &mgr, &name, l));

        if let Some(s) = sock.as_mut() {
            let mut tmp = [0u8; 2048];
            match s.read(&mut tmp) {
                Ok(0) => break, // management closed: openvpn exited
                Ok(n) => {
                    mbuf.push_str(&String::from_utf8_lossy(&tmp[..n]));
                    while let Some(i) = mbuf.find('\n') {
                        let line: String = mbuf.drain(..=i).collect();
                        if line.starts_with(">PASSWORD:Need 'Private Key'") {
                            let pass = mgr.keypass.lock().unwrap().get(&name).cloned();
                            match pass {
                                Some(p) => {
                                    let q = p.replace('\\', "\\\\").replace('"', "\\\"");
                                    if let Some(w) = stream_slot.lock().unwrap().as_mut() {
                                        let _ = w.write_all(format!("password \"Private Key\" \"{q}\"\n").as_bytes());
                                    }
                                }
                                None => push_log(&app, &mgr, &name, "The private key needs a passphrase."),
                            }
                        } else if line.starts_with(">PASSWORD:Verification Failed: 'Private Key'") {
                            push_log(&app, &mgr, &name, "Private key passphrase rejected (bad decrypt)");
                            mgr.keypass.lock().unwrap().remove(&name);
                            let _ = app.emit("key-failed", json!({ "name": name }));
                        }
                        if let Some((bin, bout)) = mgmt_bytecount(&line) {
                            let snapshot = {
                                let mut all = mgr.stats.lock().unwrap();
                                let st = all.entry(name.clone()).or_default();
                                st.bytes_in = bin;
                                st.bytes_out = bout;
                                st.clone()
                            };
                            let _ = app.emit("vpn-stats", json!({ "name": name, "stats": snapshot }));
                        }
                        if let Some(st) = mgmt_state(&line) {
                            if st == "Connected" {
                                if let Some((tunnel, server)) = mgmt_connected_ips(&line) {
                                    let mut all = mgr.stats.lock().unwrap();
                                    let e = all.entry(name.clone()).or_default();
                                    if !was_connected {
                                        e.since = now_secs();
                                    }
                                    e.tunnel_ip = tunnel;
                                    e.server_ip = server;
                                }
                            }
                            set_state(&app, &mgr, &name, st);
                            if st == "Connected" && !was_connected {
                                was_connected = true;
                                let (server, tunnel) = mgr.stats.lock().unwrap().get(&name).map(|s| (s.server_ip.clone(), s.tunnel_ip.clone())).unwrap_or_default();
                                let (a, m, n) = (app.clone(), mgr.clone(), name.clone());
                                thread::spawn(move || {
                                    if let Err(e) = hook(&a, &m, &n, "post_connect") {
                                        push_log(&a, &m, &n, &format!("[post_connect] {e}"));
                                    }
                                    if kill_switch_wanted(&m, &n) {
                                        match killswitch::apply(&server, &tunnel) {
                                            Ok(()) => {
                                                set_ks_active(&a, &m, true);
                                                push_log(&a, &m, &n, "[kill switch] on: traffic outside the VPN is blocked");
                                            }
                                            Err(e) => push_log(&a, &m, &n, &format!("[kill switch] not enabled: {e}")),
                                        }
                                    }
                                });
                            }
                            if st == "Connected" && !wiped {
                                wiped = true;
                                if let Some(f) = &credfile {
                                    let _ = fs::remove_file(f);
                                }
                            }
                        }
                    }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        } else if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
            if let Ok(mut w) = s.try_clone() {
                let _ = w.write_all(b"state on\nstate\nbytecount 2\n");
                *stream_slot.lock().unwrap() = Some(w);
            }
            sock = Some(s);
            mgmt_seen = true;
        } else {
            thread::sleep(Duration::from_millis(300));
        }

        if let Some(ch) = launcher.lock().unwrap().as_mut() {
            if let Some(success) = ch.try_exit() {
                // pkexec / the helper job stay alive as openvpn; osascript/powershell exit right after launching
                let stays_alive = cfg!(all(unix, not(target_os = "macos")));
                if stays_alive || !success {
                    break;
                }
            }
        }
        if !mgmt_seen && started.elapsed() > Duration::from_secs(180) {
            break;
        }
    }

    tail_log(&logfile, &mut offset, &mut pending, |l| push_log(&app, &mgr, &name, l));
    push_log(&app, &mgr, &name, "[openvpn stopped]");
    if let Some(f) = &credfile {
        let _ = fs::remove_file(f);
    }
    *stream_slot.lock().unwrap() = None;
    mgr.conns.lock().unwrap().remove(&name);
    mgr.stats.lock().unwrap().remove(&name);
    let stopped = stop.load(Ordering::SeqCst);

    // The link dropped by itself after having been up: try again, a few times.
    if !stopped && was_connected && retry.settings.auto_reconnect && retry.attempt < 5 {
        push_log(&app, &mgr, &name, &format!("[reconnect] connection lost, trying again ({} of 5)", retry.attempt + 1));
        set_state(&app, &mgr, &name, "Reconnecting");
        let (app2, mgr2, name2) = (app.clone(), mgr.clone(), name.clone());
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(3));
            if mgr2.cancel_reconnect.lock().unwrap().remove(&name2) || mgr2.conns.lock().unwrap().contains_key(&name2) {
                return;
            }
            if let Err(e) = connect_ovpn(&app2, &mgr2, &retry.dir, &name2, &retry.path, retry.creds, &retry.settings, retry.attempt + 1) {
                push_log(&app2, &mgr2, &name2, &format!("[reconnect] failed: {e}"));
                set_state(&app2, &mgr2, &name2, "Disconnected");
            }
        });
        return;
    }

    if mgr.ks_active.load(Ordering::SeqCst) {
        if stopped {
            match remove_killswitch(&app, &mgr) {
                Ok(()) => push_log(&app, &mgr, &name, "[kill switch] off"),
                Err(e) => push_log(&app, &mgr, &name, &format!("[kill switch] could not remove the rules: {e}")),
            }
        } else {
            push_log(&app, &mgr, &name, "[kill switch] still ON: the VPN stopped, so traffic stays blocked. Use Advanced → Remove kill-switch rules to restore the connection.");
        }
    }
    set_state(&app, &mgr, &name, "Disconnected");
    if was_connected {
        if let Err(e) = hook(&app, &mgr, &name, "post_disconnect") {
            push_log(&app, &mgr, &name, &format!("[post_disconnect] {e}"));
        }
    }
}

// ---------- WireGuard ----------

fn wg_tool() -> String {
    #[cfg(windows)]
    {
        resolve_tool("", "wireguard.exe", &[r"C:\Program Files\WireGuard\wireguard.exe"])
    }
    #[cfg(not(windows))]
    {
        resolve_tool("", "wg-quick", &["/opt/homebrew/bin/wg-quick", "/usr/local/bin/wg-quick"])
    }
}

fn wg_command(verb: &str, cfg: &Path, iface: &str) -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        let bin = wg_tool();
        let args = if verb == "up" {
            vec!["/installtunnelservice".into(), cfg.to_string_lossy().to_string()]
        } else {
            vec!["/uninstalltunnelservice".into(), iface.to_string()]
        };
        (bin, args)
    }
    #[cfg(not(windows))]
    {
        let _ = iface;
        let bin = wg_tool();
        (bin, vec![verb.into(), cfg.to_string_lossy().to_string()])
    }
}

fn connect_wg(
    app: &AppHandle,
    mgr: &Arc<Manager>,
    dir: &Path,
    name: &str,
    path: &str,
) -> Result<(), String> {
    let iface = store::iface_name(name);
    let wgdir = dir.join("wg");
    fs::create_dir_all(&wgdir).map_err(|e| e.to_string())?;
    let cfg = wgdir.join(format!("{iface}.conf"));
    let mut text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let split = routes_for(mgr, name)?;
    if !split.is_empty() {
        text = routes::apply_allowed_ips(&text, &split);
    }
    write_private(&cfg, &text).map_err(|e| e.to_string())?;
    mgr.conns.lock().unwrap().insert(
        name.into(),
        Conn {
            stream: Arc::new(Mutex::new(None)),
            child: Arc::new(Mutex::new(None)),
            stop: Arc::new(AtomicBool::new(false)),
            wg: Some((cfg.clone(), iface.clone())),
        },
    );
    wg_run(app, mgr, name, "up", cfg, iface, false);
    Ok(())
}

fn wg_run(
    app: &AppHandle,
    mgr: &Arc<Manager>,
    name: &str,
    verb: &'static str,
    cfg: PathBuf,
    iface: String,
    blocking: bool,
) {
    set_state(app, mgr, name, if verb == "up" { "Connecting" } else { "Disconnecting" });
    let (app, mgr, name) = (app.clone(), mgr.clone(), name.to_string());
    let work = move || {
        let (bin, args) = wg_command(verb, &cfg, &iface);
        let ok = match elevated_output(&bin, &args) {
            Ok(o) => {
                for l in String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .chain(String::from_utf8_lossy(&o.stderr).lines())
                {
                    push_log(&app, &mgr, &name, l);
                }
                push_log(&app, &mgr, &name, &format!("[wg {verb} exited with {}]", o.status));
                o.status.success()
            }
            Err(e) => {
                push_log(&app, &mgr, &name, &format!("could not run {bin}: {e}"));
                false
            }
        };
        match (verb, ok) {
            ("up", true) => {
                mgr.stats.lock().unwrap().insert(
                    name.clone(),
                    Stats { since: now_secs(), handshake: cfg!(target_os = "linux").then_some(0), ..Default::default() },
                );
                set_state(&app, &mgr, &name, "Connected");
                #[cfg(target_os = "linux")]
                watch_wg(app.clone(), mgr.clone(), name.clone(), iface.clone());
                if let Err(e) = hook(&app, &mgr, &name, "post_connect") {
                    push_log(&app, &mgr, &name, &format!("[post_connect] {e}"));
                }
            }
            ("up", false) => {
                mgr.conns.lock().unwrap().remove(&name);
                set_state(&app, &mgr, &name, "Disconnected");
            }
            (_, true) => {
                mgr.conns.lock().unwrap().remove(&name);
                mgr.stats.lock().unwrap().remove(&name);
                set_state(&app, &mgr, &name, "Disconnected");
                if let Err(e) = hook(&app, &mgr, &name, "post_disconnect") {
                    push_log(&app, &mgr, &name, &format!("[post_disconnect] {e}"));
                }
            }
            (_, false) => {
                if let Some(c) = mgr.conns.lock().unwrap().get(&name) {
                    c.stop.store(false, Ordering::SeqCst);
                }
                set_state(&app, &mgr, &name, "Connected");
            }
        }
    };
    if blocking {
        work();
    } else {
        thread::spawn(work);
    }
}

pub fn version(settings: &Settings) -> String {
    let mut c = Command::new(openvpn_bin(settings));
    c.arg("--version");
    #[cfg(windows)]
    c.creation_flags(0x0800_0000);
    match c.output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").to_string(),
        Err(_) => "not found".into(),
    }
}

// ---------- system check ----------

#[derive(serde::Serialize)]
pub struct Requirement {
    pub id: &'static str,
    pub label: String,
    pub ok: bool,
    pub detail: String,
    pub hint: String,
    pub needed_for: &'static str,
    /// nice to have: does not make the "missing" banner appear
    pub optional: bool,
}

fn install_hint(linux: &str, mac: &str, windows: &str) -> String {
    if cfg!(target_os = "macos") { mac } else if cfg!(windows) { windows } else { linux }.into()
}

/// Is everything installed that a connection needs?
pub fn check(settings: &Settings) -> Vec<Requirement> {
    let mut out = Vec::new();

    let ovpn = openvpn_bin(settings);
    let ovpn_ok = tool_exists(&ovpn);
    out.push(Requirement {
        id: "openvpn",
        label: "OpenVPN".into(),
        ok: ovpn_ok,
        detail: if ovpn_ok { format!("{} ({ovpn})", version(settings)) } else { "not found".into() },
        hint: install_hint(
            "Install it: sudo apt install openvpn  (Fedora: sudo dnf install openvpn)",
            "Install it: brew install openvpn",
            "Install the OpenVPN Community edition: https://openvpn.net/community-downloads/",
        ),
        needed_for: ".ovpn connections",
        optional: false,
    });

    let wg = wg_tool();
    let wg_ok = tool_exists(&wg);
    out.push(Requirement {
        id: "wireguard",
        label: "WireGuard".into(),
        ok: wg_ok,
        detail: if wg_ok { wg } else { "not found".into() },
        hint: install_hint(
            "Install it: sudo apt install wireguard-tools  (Fedora: sudo dnf install wireguard-tools)",
            "Install it: brew install wireguard-tools",
            "Install WireGuard for Windows: https://www.wireguard.com/install/",
        ),
        needed_for: "WireGuard .conf connections",
        optional: false,
    });

    let (elev_name, elev_ok) = if cfg!(target_os = "macos") {
        ("osascript", tool_exists("osascript"))
    } else if cfg!(windows) {
        ("PowerShell", tool_exists("powershell"))
    } else {
        ("pkexec (polkit)", tool_exists("pkexec"))
    };
    out.push(Requirement {
        id: "elevation",
        label: format!("Administrator prompt: {elev_name}"),
        ok: elev_ok,
        detail: if elev_ok { "available".into() } else { "not found".into() },
        hint: install_hint(
            "Install it: sudo apt install policykit-1  (Fedora: sudo dnf install polkit)",
            "osascript ships with macOS: your system looks damaged",
            "PowerShell ships with Windows: check that it is on your PATH",
        ),
        needed_for: "starting any connection",
        optional: false,
    });
    #[cfg(target_os = "linux")]
    {
        let ok = Path::new("/etc/openvpn/update-systemd-resolved").exists();
        out.push(Requirement {
            id: "dns",
            label: "DNS helper (openvpn-systemd-resolved)".into(),
            ok,
            detail: if ok { "installed".into() } else { "not installed".into() },
            hint: "Install it so the VPN's DNS servers are used: sudo apt install openvpn-systemd-resolved".into(),
            needed_for: "DNS servers pushed by the VPN (OpenVPN)",
            optional: true,
        });
    }
    out
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn finds_programs_and_reports_missing_ones() {
        assert!(which("sh").is_some());
        assert!(which("definitely-not-installed-xyz").is_none());
        assert!(tool_exists("/bin/sh") || tool_exists("/usr/bin/sh"));
        assert!(!tool_exists("/nonexistent/openvpn"));
        let s = Settings { openvpn_bin: "/nonexistent/openvpn".into(), ..Default::default() };
        let r = check(&s);
        let ids: Vec<_> = r.iter().map(|x| x.id).collect();
        assert_eq!(&ids[..3], ["openvpn", "wireguard", "elevation"]);
        assert!(!r[0].ok && r[0].hint.contains("openvpn"));
    }

    #[test]
    fn reads_the_handshake_from_wg_dump() {
        let dump = "PRIV\tPUB\t51820\toff\n\
                    PEER1\t(none)\t94.112.80.71:51820\t0.0.0.0/0\t1700000100\t2048\t1024\t25\n\
                    PEER2\t(none)\t(none)\t10.0.0.2/32\t1700000500\t10\t20\toff\n";
        assert_eq!(parse_wg_dump(dump), (1700000500, 2058, 1044, "94.112.80.71".to_string()));
        // no peer has shaken hands yet / ipv6 endpoint / garbage
        assert_eq!(parse_wg_dump("PRIV\tPUB\t0\toff\nP\t(none)\t[2001:db8::1]:51820\t0.0.0.0/0\t0\t0\t0\toff\n"), (0, 0, 0, "2001:db8::1".to_string()));
        assert_eq!(parse_wg_dump("nonsense"), (0, 0, 0, String::new()));
    }
}
