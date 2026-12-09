//! Process control for OpenVPN and WireGuard, with per-OS privilege elevation.
//!
//! OpenVPN: launched elevated with `--log <file>` and `--management`. A monitor thread
//! tails the log and talks to the management port (state updates, clean SIGTERM).
//! WireGuard: `wg-quick up/down` (Linux/macOS) or `wireguard.exe` tunnel services (Windows).
use crate::store::{self, Settings};
use serde_json::json;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub struct Conn {
    stream: Arc<Mutex<Option<TcpStream>>>,
    child: Arc<Mutex<Option<Child>>>,
    /// Some((config copy, interface name)) for WireGuard
    wg: Option<(PathBuf, String)>,
}

#[derive(Default)]
pub struct Manager {
    pub conns: Mutex<HashMap<String, Conn>>,
    pub states: Mutex<HashMap<String, String>>,
    pub logs: Mutex<HashMap<String, Vec<String>>>,
}

// ---------- events ----------

fn set_state(app: &AppHandle, mgr: &Manager, name: &str, state: &str) {
    mgr.states.lock().unwrap().insert(name.into(), state.into());
    let _ = app.emit("vpn-state", json!({ "name": name, "state": state }));
}

fn push_log(app: &AppHandle, mgr: &Manager, name: &str, line: &str) {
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
fn elevated(bin: &str, args: &[String], wait: bool) -> Command {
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
        return c;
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
        return c;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = wait;
        let mut c = Command::new("pkexec");
        c.arg(bin).args(args);
        c
    }
}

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
    mgr.logs.lock().unwrap().insert(name.into(), Vec::new());
    if wg {
        connect_wg(app, mgr, dir, name, path)
    } else {
        connect_ovpn(app, mgr, dir, name, path, creds, settings)
    }
}

pub fn disconnect(app: &AppHandle, mgr: &Arc<Manager>, name: &str, blocking: bool) {
    enum Act {
        Ovpn(Arc<Mutex<Option<TcpStream>>>, Arc<Mutex<Option<Child>>>),
        Wg(PathBuf, String),
    }
    let act = match mgr.conns.lock().unwrap().get(name) {
        Some(c) => match &c.wg {
            Some((cfg, iface)) => Act::Wg(cfg.clone(), iface.clone()),
            None => Act::Ovpn(c.stream.clone(), c.child.clone()),
        },
        None => return,
    };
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
                    let _ = ch.kill();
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

fn connect_ovpn(
    app: &AppHandle,
    mgr: &Arc<Manager>,
    dir: &Path,
    name: &str,
    path: &str,
    creds: Option<(String, String)>,
    settings: &Settings,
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

    let mut args: Vec<String> = vec!["--config".into(), cfg.clone()];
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

    let mut credfile = None;
    if let Some((u, p)) = creds {
        let f = dir.join(format!("creds-{iface}.tmp"));
        write_private(&f, &format!("{u}\n{p}\n")).map_err(|e| e.to_string())?;
        args.extend(["--auth-user-pass".into(), f.to_string_lossy().to_string()]);
        credfile = Some(f);
    }
    args.extend(store::split_args(&settings.extra_args));

    set_state(app, mgr, name, "Connecting");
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

    let stream = Arc::new(Mutex::new(None));
    let child = Arc::new(Mutex::new(Some(child)));
    mgr.conns.lock().unwrap().insert(
        name.into(),
        Conn { stream: stream.clone(), child: child.clone(), wg: None },
    );

    let (app, mgr, name) = (app.clone(), mgr.clone(), name.to_string());
    thread::spawn(move || monitor(app, mgr, name, port, logfile, child, stream, credfile));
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

#[allow(clippy::too_many_arguments)]
fn monitor(
    app: AppHandle,
    mgr: Arc<Manager>,
    name: String,
    port: u16,
    logfile: PathBuf,
    launcher: Arc<Mutex<Option<Child>>>,
    stream_slot: Arc<Mutex<Option<TcpStream>>>,
    credfile: Option<PathBuf>,
) {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let (mut offset, mut pending) = (0u64, String::new());
    let mut sock: Option<TcpStream> = None;
    let mut mbuf = String::new();
    let started = Instant::now();
    let mut mgmt_seen = false;
    let mut wiped = false;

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
                        if let Some(st) = mgmt_state(&line) {
                            set_state(&app, &mgr, &name, st);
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
                let _ = w.write_all(b"state on\nstate\n");
                *stream_slot.lock().unwrap() = Some(w);
            }
            sock = Some(s);
            mgmt_seen = true;
        } else {
            thread::sleep(Duration::from_millis(300));
        }

        if let Some(ch) = launcher.lock().unwrap().as_mut() {
            if let Ok(Some(status)) = ch.try_wait() {
                // pkexec stays alive as openvpn; osascript/powershell exit right after launching
                let stays_alive = cfg!(all(unix, not(target_os = "macos")));
                if stays_alive || !status.success() {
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
    set_state(&app, &mgr, &name, "Disconnected");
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
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    write_private(&cfg, &text).map_err(|e| e.to_string())?;
    mgr.conns.lock().unwrap().insert(
        name.into(),
        Conn {
            stream: Arc::new(Mutex::new(None)),
            child: Arc::new(Mutex::new(None)),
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
        let mut cmd = elevated(&bin, &args, true);
        let ok = match cmd.output() {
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
            ("up", true) => set_state(&app, &mgr, &name, "Connected"),
            ("up", false) => {
                mgr.conns.lock().unwrap().remove(&name);
                set_state(&app, &mgr, &name, "Disconnected");
            }
            (_, true) => {
                mgr.conns.lock().unwrap().remove(&name);
                set_state(&app, &mgr, &name, "Disconnected");
            }
            (_, false) => set_state(&app, &mgr, &name, "Connected"),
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
    });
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
        let mut s = Settings::default();
        s.openvpn_bin = "/nonexistent/openvpn".into();
        let r = check(&s);
        let ids: Vec<_> = r.iter().map(|x| x.id).collect();
        assert_eq!(ids, ["openvpn", "wireguard", "elevation"]);
        assert!(!r[0].ok && r[0].hint.contains("openvpn"));
    }
}
