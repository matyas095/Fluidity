#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backup;
mod diagnostics;
#[cfg(target_os = "linux")]
mod helper;
mod hints;
mod killswitch;
mod network;
mod opts;
mod routes;
mod secrets;
mod store;
mod tray;
mod update;
mod vpn;

use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use opts::ProfileOpts;
use store::{Profiles, Settings};
use tauri::{AppHandle, Manager as _, State, WindowEvent};

struct AppState {
    dir: PathBuf,
    settings: Mutex<Settings>,
    profiles: Mutex<Profiles>,
    mgr: Arc<vpn::Manager>,
}

impl AppState {
    fn save_profiles(&self) -> Result<(), String> {
        store::save_json(&self.dir.join("profiles.json"), &*self.profiles.lock().unwrap())
    }
    fn path_of(&self, name: &str) -> Result<String, String> {
        self.profiles
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or_else(|| format!("unknown connection '{name}'"))
    }
    fn save_opts(&self) -> Result<(), String> {
        let sorted: std::collections::BTreeMap<_, _> =
            self.mgr.opts.lock().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        store::save_json(&self.dir.join("profile_opts.json"), &sorted)
    }
    fn is_active(&self, name: &str) -> bool {
        self.mgr.conns.lock().unwrap().contains_key(name)
    }
}

#[derive(Serialize)]
struct Info {
    name: String,
    path: String,
    kind: &'static str,
    state: String,
    needs_auth: bool,
    needs_key: bool,
    saved_key: bool,
    folder: String,
    saved_login: bool,
}

#[tauri::command]
fn list(state: State<AppState>) -> Vec<Info> {
    let states = state.mgr.states.lock().unwrap();
    let opts = state.mgr.opts.lock().unwrap();
    state
        .profiles
        .lock()
        .unwrap()
        .iter()
        .map(|(name, path)| Info {
            name: name.clone(),
            path: path.clone(),
            kind: if store::is_wireguard(path) { "WireGuard" } else { "OpenVPN" },
            state: states.get(name).cloned().unwrap_or_else(|| "Disconnected".into()),
            needs_auth: store::needs_auth(path),
            needs_key: store::needs_key_pass(path),
            saved_key: opts.get(name).is_some_and(|o| o.saved_key),
            folder: opts.get(name).map(|o| o.folder.clone()).unwrap_or_default(),
            saved_login: opts.get(name).is_some_and(|o| o.saved_login),
        })
        .collect()
}

#[derive(Serialize)]
struct Imported {
    name: String,
    warnings: Vec<String>,
}

fn unique_name(state: &AppState, base: &str) -> String {
    let p = state.profiles.lock().unwrap();
    let mut name = base.to_string();
    let mut i = 2;
    while p.contains_key(&name) {
        name = format!("{base} {i}");
        i += 1;
    }
    name
}

/// Stored connections live in <config dir>/profiles/<name>/
fn managed_dir(state: &AppState, config_path: &str) -> Option<PathBuf> {
    let parent = Path::new(config_path).parent()?;
    parent.starts_with(state.dir.join("profiles")).then(|| parent.to_path_buf())
}

#[tauri::command]
fn import_profile(path: String, state: State<AppState>) -> Result<Imported, String> {
    let src = PathBuf::from(&path);
    let stem = src
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or("bad file name")?;
    let name = unique_name(&state, &stem);
    let dest = state.dir.join("profiles").join(store::safe_dirname(&name));
    let _ = fs::remove_dir_all(&dest); // leftovers of a connection with the same folder name
    let (cfg, warnings) = store::import_copy(&src, &dest)?;
    state
        .profiles
        .lock()
        .unwrap()
        .insert(name.clone(), cfg.to_string_lossy().to_string());
    state.save_profiles()?;
    Ok(Imported { name, warnings })
}

/// Stores a connection typed in or downloaded as text (WireGuard or OpenVPN, detected from the text).
fn create_from_text(state: &AppState, name: &str, text: &str) -> Result<Imported, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Give the connection a name.".into());
    }
    if text.trim().is_empty() {
        return Err("The configuration is empty.".into());
    }
    let unique = unique_name(state, name);
    let folder = store::safe_dirname(&unique);
    let dest = state.dir.join("profiles").join(&folder);
    let _ = fs::remove_dir_all(&dest);
    fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
    let ext = if store::looks_like_wireguard(text) { "conf" } else { "ovpn" };
    let file = dest.join(format!("{folder}.{ext}"));
    fs::write(&file, text).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&file, fs::Permissions::from_mode(0o600));
    }
    state.profiles.lock().unwrap().insert(unique.clone(), file.to_string_lossy().to_string());
    state.save_profiles()?;
    Ok(Imported { name: unique, warnings: Vec::new() })
}

#[tauri::command]
fn create_profile(name: String, text: String, state: State<AppState>) -> Result<Imported, String> {
    create_from_text(&state, &name, &text)
}

#[tauri::command]
async fn import_url(url: String, state: State<'_, AppState>) -> Result<Imported, String> {
    if !url.starts_with("https://") {
        return Err("Only https:// links are accepted.".into());
    }
    let u = url.clone();
    let text = tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
        use std::io::Read;
        let resp = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .get(&u)
            .call()
            .map_err(|e| format!("download failed: {e}"))?;
        let mut text = String::new();
        resp.into_reader().take(1 << 20).read_to_string(&mut text).map_err(|e| e.to_string())?;
        Ok(text)
    })
    .await
    .map_err(|e| e.to_string())??;
    let last = url.split('?').next().unwrap_or("").rsplit('/').next().unwrap_or("");
    let stem = Path::new(last).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    create_from_text(&state, if stem.is_empty() { "downloaded" } else { &stem }, &text)
}

#[derive(Serialize)]
struct WgKeys {
    private_key: String,
    public_key: String,
}

#[tauri::command]
fn wg_genkey() -> Result<WgKeys, String> {
    use std::{io::Write, process::{Command, Stdio}};
    let run = |args: &[&str], input: Option<&str>| -> Result<String, String> {
        let mut c = Command::new("wg")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "The `wg` tool is not installed (WireGuard tools).".to_string())?;
        if let (Some(mut stdin), Some(text)) = (c.stdin.take(), input) {
            stdin.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        }
        let out = c.wait_with_output().map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let private_key = run(&["genkey"], None)?;
    let public_key = run(&["pubkey"], Some(&private_key))?;
    Ok(WgKeys { private_key, public_key })
}

#[tauri::command]
fn get_opts(name: String, state: State<AppState>) -> ProfileOpts {
    state.mgr.opts.lock().unwrap().get(&name).cloned().unwrap_or_default()
}

#[tauri::command]
fn set_opts(name: String, mut opts: ProfileOpts, state: State<AppState>) -> Result<(), String> {
    routes::parse_routes(&opts.split_routes).map_err(|e| format!("Only-these-networks list: {e}"))?;
    opts.folder = opts.folder.trim().to_string();
    // the keychain flag is managed by save_login / forget_login, not by this dialog
    {
        let cur = state.mgr.opts.lock().unwrap();
        opts.saved_login = cur.get(&name).is_some_and(|o| o.saved_login);
        opts.saved_key = cur.get(&name).is_some_and(|o| o.saved_key);
    }
    state.mgr.opts.lock().unwrap().insert(name, opts);
    state.save_opts()
}

#[tauri::command]
fn save_login(name: String, username: String, password: String, state: State<AppState>) -> Result<(), String> {
    secrets::save(&name, &username, &password)?;
    state.mgr.opts.lock().unwrap().entry(name).or_default().saved_login = true;
    state.save_opts()
}

#[tauri::command]
fn save_key_passphrase(name: String, passphrase: String, state: State<AppState>) -> Result<(), String> {
    secrets::save(&format!("{name}#key"), "key", &passphrase)?;
    state.mgr.opts.lock().unwrap().entry(name).or_default().saved_key = true;
    state.save_opts()
}

#[tauri::command]
fn forget_login(name: String, state: State<AppState>) -> Result<(), String> {
    secrets::forget(&name);
    secrets::forget(&format!("{name}#key"));
    if let Some(o) = state.mgr.opts.lock().unwrap().get_mut(&name) {
        o.saved_login = false;
        o.saved_key = false;
    }
    state.save_opts()
}

#[tauri::command]
fn get_hint(name: String, state: State<AppState>) -> Option<String> {
    state.mgr.last_hint.lock().unwrap().get(&name).cloned()
}

#[tauri::command]
fn diagnostics(name: Option<String>, state: State<AppState>) -> String {
    let settings = state.settings.lock().unwrap().clone();
    let mut t = format!("Fluidity {}\n{} {}\n", update::CURRENT, std::env::consts::OS, std::env::consts::ARCH);
    if let Ok(os) = fs::read_to_string("/etc/os-release") {
        if let Some(pretty) = os.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")) {
            t += &format!("{}\n", pretty.trim_matches('"'));
        }
    }
    t += "\nRequirements:\n";
    for r in vpn::check(&settings) {
        t += &format!("  [{}] {}: {}\n", if r.ok { "ok" } else { "missing" }, r.label, if r.ok { &r.detail } else { &r.hint });
    }
    t += &format!(
        "\nSettings: theme={} language={} tray={} reconnect={} dns_helper={} notifications={} wifi_rules={} updates={}\n",
        settings.theme, settings.language, settings.close_to_tray, settings.auto_reconnect, settings.dns_helper,
        settings.notifications, settings.wifi_rules, settings.check_updates
    );
    let profiles = state.profiles.lock().unwrap();
    let states = state.mgr.states.lock().unwrap();
    t += &format!("\nConnections: {}\n", profiles.len());
    for (i, (n, path)) in profiles.iter().enumerate() {
        let kind = if store::is_wireguard(path) { "WireGuard" } else { "OpenVPN" };
        t += &format!("  {}. {} - {}\n", i + 1, kind, states.get(n).map(String::as_str).unwrap_or("Disconnected"));
    }
    if let Some(n) = name {
        if let Some(h) = state.mgr.last_hint.lock().unwrap().get(&n) {
            t += &format!("\nLast hint: {h}\n");
        }
        let logs = state.mgr.logs.lock().unwrap();
        let lines = logs.get(&n).cloned().unwrap_or_default();
        t += "\nLog (last 80 lines):\n";
        t += &lines[lines.len().saturating_sub(80)..].join("\n");
        t += "\n";
    }
    diagnostics::redact(&t)
}

#[tauri::command]
async fn export_backup(path: String, password: String, state: State<'_, AppState>) -> Result<usize, String> {
    let profiles = state.profiles.lock().unwrap().clone();
    let opts: std::collections::BTreeMap<_, _> = state.mgr.opts.lock().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let dir = state.dir.clone();
    let n = profiles.len();
    tauri::async_runtime::spawn_blocking(move || -> Result<usize, String> {
        let bytes = backup::export(&dir, &profiles, &opts, &password)?;
        fs::write(&path, bytes).map_err(|e| e.to_string())?;
        Ok(n)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn import_backup(path: String, password: String, state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let bytes = fs::read(&path).map_err(|e| e.to_string())?;
    let dir = state.dir.clone();
    let mut profiles = state.profiles.lock().unwrap().clone();
    let mut opts: std::collections::BTreeMap<_, _> = state.mgr.opts.lock().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let (added, profiles, opts) = tauri::async_runtime::spawn_blocking(move || {
        let added = backup::import(&dir, &bytes, &password, &mut profiles, &mut opts)?;
        Ok::<_, String>((added, profiles, opts))
    })
    .await
    .map_err(|e| e.to_string())??;
    *state.profiles.lock().unwrap() = profiles;
    *state.mgr.opts.lock().unwrap() = opts.into_iter().collect();
    state.save_profiles()?;
    state.save_opts()?;
    Ok(added)
}

#[tauri::command]
fn get_stats(name: String, state: State<AppState>) -> Option<vpn::Stats> {
    state.mgr.stats.lock().unwrap().get(&name).cloned()
}

#[tauri::command]
async fn kill_switch_status(state: State<'_, AppState>) -> Result<bool, String> {
    Ok(state.mgr.ks_active.load(std::sync::atomic::Ordering::SeqCst))
}

#[tauri::command]
async fn remove_kill_switch(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let mgr = state.mgr.clone();
    tauri::async_runtime::spawn_blocking(move || vpn::remove_killswitch(&app, &mgr))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn remove_profile(name: String, state: State<AppState>) -> Result<(), String> {
    if state.is_active(&name) {
        return Err("Disconnect first.".into());
    }
    state.mgr.opts.lock().unwrap().remove(&name);
    let _ = state.save_opts();
    secrets::forget(&name); // do not leave a deleted connection's login in the keychain
    secrets::forget(&format!("{name}#key"));
    if let Some(path) = state.profiles.lock().unwrap().remove(&name) {
        if let Some(dir) = managed_dir(&state, &path) {
            let _ = fs::remove_dir_all(dir); // only ever inside our own profiles folder
        }
    }
    state.save_profiles()
}

#[tauri::command]
fn duplicate_profile(name: String, state: State<AppState>) -> Result<(), String> {
    let src = PathBuf::from(state.path_of(&name)?);
    let new_name = unique_name(&state, &format!("{name} copy"));
    let ext = src.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    let new_cfg = match managed_dir(&state, &src.to_string_lossy()) {
        Some(dir) => {
            let dest = state.dir.join("profiles").join(store::safe_dirname(&new_name));
            store::copy_dir(&dir, &dest).map_err(|e| e.to_string())?;
            let renamed = dest.join(format!("{}{ext}", store::safe_dirname(&new_name)));
            fs::rename(dest.join(src.file_name().ok_or("bad path")?), &renamed)
                .map_err(|e| e.to_string())?;
            renamed
        }
        None => {
            // an older, by-reference connection: copy the file next to the original
            let dst = src.with_file_name(format!("{new_name}{ext}"));
            fs::copy(&src, &dst).map_err(|e| e.to_string())?;
            dst
        }
    };
    let copied = state.mgr.opts.lock().unwrap().get(&name).cloned();
    if let Some(mut o) = copied {
        // the keychain entries belong to the original, not to the copy
        o.saved_login = false;
        o.saved_key = false;
        state.mgr.opts.lock().unwrap().insert(new_name.clone(), o);
        let _ = state.save_opts();
    }
    state
        .profiles
        .lock()
        .unwrap()
        .insert(new_name, new_cfg.to_string_lossy().to_string());
    state.save_profiles()
}

#[tauri::command]
fn read_config(name: String, state: State<AppState>) -> Result<String, String> {
    fs::read_to_string(state.path_of(&name)?).map_err(|e| e.to_string())
}

#[tauri::command]
fn write_config(name: String, text: String, state: State<AppState>) -> Result<(), String> {
    if state.is_active(&name) {
        return Err("Disconnect first.".into());
    }
    fs::write(state.path_of(&name)?, text).map_err(|e| e.to_string())
}

#[tauri::command]
async fn connect(
    name: String,
    username: Option<String>,
    password: Option<String>,
    key_passphrase: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let path = state.path_of(&name)?;
    let creds = match (username, password) {
        (Some(u), Some(p)) => Some((u, p)),
        _ if state.mgr.opts.lock().unwrap().get(&name).is_some_and(|o| o.saved_login) => {
            let found = secrets::load(&name);
            if found.is_none() {
                // the keychain entry is gone (deleted elsewhere, locked, other account): ask again next time
                if let Some(o) = state.mgr.opts.lock().unwrap().get_mut(&name) {
                    o.saved_login = false;
                }
                let _ = state.save_opts();
            }
            found
        }
        _ => None,
    };
    state.mgr.keypass.lock().unwrap().remove(&name);
    let key = match key_passphrase {
        Some(k) if !k.is_empty() => Some(k),
        _ if state.mgr.opts.lock().unwrap().get(&name).is_some_and(|o| o.saved_key) => {
            let found = secrets::load(&format!("{name}#key")).map(|(_, p)| p);
            if found.is_none() {
                if let Some(o) = state.mgr.opts.lock().unwrap().get_mut(&name) {
                    o.saved_key = false;
                }
                let _ = state.save_opts();
            }
            found
        }
        _ => None,
    };
    if let Some(k) = key {
        state.mgr.keypass.lock().unwrap().insert(name.clone(), k);
    }
    if store::needs_key_pass(&path) && !state.mgr.keypass.lock().unwrap().contains_key(&name) {
        // starting OpenVPN now would hang silently, waiting for a passphrase nobody can type
        return Err("This connection's private key is password-protected: enter its passphrase (use the sign-in dialog).".into());
    }
    let settings = state.settings.lock().unwrap().clone();
    let (mgr, dir) = (state.mgr.clone(), state.dir.clone());
    tauri::async_runtime::spawn_blocking(move || vpn::connect(&app, &mgr, &dir, &name, &path, creds, &settings))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn disconnect(name: String, app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let mgr = state.mgr.clone();
    tauri::async_runtime::spawn_blocking(move || vpn::disconnect(&app, &mgr, &name, false))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_log(name: String, state: State<AppState>) -> Vec<String> {
    state.mgr.logs.lock().unwrap().get(&name).cloned().unwrap_or_default()
}

#[tauri::command]
fn get_settings(state: State<AppState>) -> Settings {
    state.settings.lock().unwrap().clone()
}

#[tauri::command]
fn set_settings(settings: Settings, state: State<AppState>) -> Result<(), String> {
    *state.settings.lock().unwrap() = settings.clone();
    store::save_json(&state.dir.join("settings.json"), &settings)
}

#[tauri::command]
fn openvpn_version(state: State<AppState>) -> String {
    vpn::version(&state.settings.lock().unwrap())
}

#[tauri::command]
fn check_requirements(state: State<AppState>) -> Vec<vpn::Requirement> {
    vpn::check(&state.settings.lock().unwrap())
}

#[tauri::command]
async fn check_update(state: State<'_, AppState>) -> Result<update::UpdateInfo, String> {
    let settings = state.settings.lock().unwrap().clone();
    tauri::async_runtime::spawn_blocking(move || update::check(&settings))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn install_update(
    asset: update::Asset,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let mgr = state.mgr.clone();
    tauri::async_runtime::spawn_blocking(move || update::install(&app, &mgr, &asset))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    update::open_url(&url)
}

#[tauri::command]
fn app_version() -> &'static str {
    update::CURRENT
}

#[tauri::command]
fn get_autostart(app: AppHandle) -> bool {
    use tauri_plugin_autostart::ManagerExt;
    app.autolaunch().is_enabled().unwrap_or(false)
}

#[tauri::command]
fn set_autostart(enabled: bool, app: AppHandle) -> Result<(), String> {
    use tauri_plugin_autostart::ManagerExt;
    let launcher = app.autolaunch();
    (if enabled { launcher.enable() } else { launcher.disable() }).map_err(|e| e.to_string())
}

#[tauri::command]
fn config_dir(state: State<AppState>) -> String {
    state.dir.to_string_lossy().to_string()
}

fn main() {
    tauri::Builder::default()
        // a second launch (e.g. from the app menu while the window is hidden in the tray) brings the first one forward
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| tray::show_window(app)))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--hidden"]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_window_state::Builder::default().build())
        .setup(|app| {
            let dir = app.path().app_config_dir()?;
            fs::create_dir_all(&dir)?;
            let mgr = Arc::new(vpn::Manager::default());
            let saved: std::collections::BTreeMap<String, ProfileOpts> =
                store::load_json(&dir.join("profile_opts.json"));
            *mgr.opts.lock().unwrap() = saved.into_iter().collect();
            app.manage(AppState {
                settings: Mutex::new(store::load_json(&dir.join("settings.json"))),
                profiles: Mutex::new(store::load_json(&dir.join("profiles.json"))),
                mgr,
                dir,
            });
            network::start(app.handle().clone());
            match tray::init(app.handle()) {
                // started at login (--hidden): stay in the tray, no window
                Ok(()) if std::env::args().any(|a| a == "--hidden") => {
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.hide();
                    }
                }
                Ok(()) => {}
                Err(e) => eprintln!("no tray icon: {e}"),
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                // keep running in the tray: just hide the window (only if there is a tray to bring it back)
                if state.settings.lock().unwrap().close_to_tray && tray::exists(window.app_handle()) {
                    api.prevent_close();
                    let _ = window.hide();
                    return;
                }
                if state.settings.lock().unwrap().disconnect_on_quit {
                    vpn::disconnect_all(window.app_handle(), &state.mgr);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            list,
            import_profile,
            remove_profile,
            duplicate_profile,
            read_config,
            write_config,
            connect,
            disconnect,
            get_log,
            get_settings,
            set_settings,
            openvpn_version,
            config_dir,
            check_requirements,
            create_profile,
            import_url,
            wg_genkey,
            get_opts,
            set_opts,
            get_stats,
            kill_switch_status,
            remove_kill_switch,
            save_login,
            save_key_passphrase,
            forget_login,
            get_hint,
            diagnostics,
            export_backup,
            import_backup,
            get_autostart,
            set_autostart,
            check_update,
            install_update,
            open_url,
            app_version
        ])
        .run(tauri::generate_context!())
        .expect("error while running Fluidity");
}
