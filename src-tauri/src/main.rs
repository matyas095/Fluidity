#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod store;
mod update;
mod vpn;

use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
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
}

#[tauri::command]
fn list(state: State<AppState>) -> Vec<Info> {
    let states = state.mgr.states.lock().unwrap();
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

#[tauri::command]
fn remove_profile(name: String, state: State<AppState>) -> Result<(), String> {
    if state.is_active(&name) {
        return Err("Disconnect first.".into());
    }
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
fn connect(
    name: String,
    username: Option<String>,
    password: Option<String>,
    app: AppHandle,
    state: State<AppState>,
) -> Result<(), String> {
    let path = state.path_of(&name)?;
    let creds = match (username, password) {
        (Some(u), Some(p)) => Some((u, p)),
        _ => None,
    };
    let settings = state.settings.lock().unwrap().clone();
    vpn::connect(&app, &state.mgr, &state.dir, &name, &path, creds, &settings)
}

#[tauri::command]
fn disconnect(name: String, app: AppHandle, state: State<AppState>) {
    vpn::disconnect(&app, &state.mgr, &name, false);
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
fn config_dir(state: State<AppState>) -> String {
    state.dir.to_string_lossy().to_string()
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let dir = app.path().app_config_dir()?;
            fs::create_dir_all(&dir)?;
            app.manage(AppState {
                settings: Mutex::new(store::load_json(&dir.join("settings.json"))),
                profiles: Mutex::new(store::load_json(&dir.join("profiles.json"))),
                mgr: Arc::new(vpn::Manager::default()),
                dir,
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { .. } = event {
                let state = window.state::<AppState>();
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
            check_update,
            install_update,
            open_url,
            app_version
        ])
        .run(tauri::generate_context!())
        .expect("error while running Fluidity");
}
