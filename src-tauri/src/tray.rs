//! System tray icon: a menu with every connection (click to connect or disconnect), Show and Quit.
use crate::{store, vpn, AppState};
use serde_json::json;
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager,
};

pub fn init(app: &AppHandle) -> tauri::Result<()> {
    let menu = build_menu(app)?;
    let mut builder = TrayIconBuilder::with_id("main").tooltip("Fluidity").menu(&menu);
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.on_menu_event(|app, event| on_event(app, event.id().as_ref())).build(app)?;
    Ok(())
}

pub fn exists(app: &AppHandle) -> bool {
    app.tray_by_id("main").is_some()
}

/// Rebuilds the menu (called whenever a connection changes state).
pub fn refresh(app: &AppHandle) {
    if !exists(app) {
        return;
    }
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let (Some(tray), Ok(menu)) = (handle.tray_by_id("main"), build_menu(&handle)) {
            let _ = tray.set_menu(Some(menu));
        }
    });
}

fn build_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::new(app)?;
    if let Some(state) = app.try_state::<AppState>() {
        let profiles: Vec<String> = state.profiles.lock().unwrap().keys().cloned().collect();
        let states = state.mgr.states.lock().unwrap().clone();
        for name in &profiles {
            let st = states.get(name).map(String::as_str).unwrap_or("Disconnected");
            let mark = if st == "Connected" { "●" } else { "○" };
            let item = MenuItem::with_id(app, format!("conn:{name}"), format!("{mark}  {name}  ({st})"), true, None::<&str>)?;
            menu.append(&item)?;
        }
        if !profiles.is_empty() {
            menu.append(&PredefinedMenuItem::separator(app)?)?;
        }
    }
    menu.append(&MenuItem::with_id(app, "show", "Show Fluidity", true, None::<&str>)?)?;
    menu.append(&MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?)?;
    Ok(menu)
}

pub fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn on_event(app: &AppHandle, id: &str) {
    match id {
        "show" => show_window(app),
        "quit" => {
            let state = app.state::<AppState>();
            if state.settings.lock().unwrap().disconnect_on_quit {
                vpn::disconnect_all(app, &state.mgr);
            }
            app.exit(0);
        }
        _ => {
            let Some(name) = id.strip_prefix("conn:") else { return };
            let (app, name) = (app.clone(), name.to_string());
            std::thread::spawn(move || toggle(&app, &name));
        }
    }
}

fn toggle(app: &AppHandle, name: &str) {
    let state = app.state::<AppState>();
    let active = state.mgr.conns.lock().unwrap().contains_key(name)
        || state.mgr.states.lock().unwrap().get(name).is_some_and(|s| s == "Reconnecting");
    if active {
        vpn::disconnect(app, &state.mgr, name, false);
        return;
    }
    let Some(path) = state.profiles.lock().unwrap().get(name).cloned() else { return };
    let saved_key = state.mgr.opts.lock().unwrap().get(name).is_some_and(|o| o.saved_key);
    if store::needs_auth(&path) || (store::needs_key_pass(&path) && !saved_key) {
        // needs a username and password: let the window ask for them
        show_window(app);
        let _ = app.emit("tray-toggle", json!({ "name": name }));
        return;
    }
    let settings = state.settings.lock().unwrap().clone();
    vpn::load_saved_key(&state.mgr, name);
    if let Err(e) = vpn::connect(app, &state.mgr, &state.dir, name, &path, None, &settings) {
        show_window(app);
        let _ = app.emit("app-error", json!({ "message": e }));
    }
}
