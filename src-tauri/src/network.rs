#![allow(dead_code)] // the Windows/macOS parts are only called on those systems; their tests run everywhere
//! Wi-Fi rules: connect a chosen VPN when you join a network that is not on your trusted list, and
//! disconnect it again (if Fluidity started it) when you reach a trusted one.
use crate::{store, vpn, AppState};
use std::{process::Command, thread, time::Duration};
use tauri::{AppHandle, Manager};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// `nmcli -t -f active,ssid dev wifi` → "yes:MyNetwork" (colons inside names are escaped as `\:`)
pub fn parse_nmcli(out: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let rest = l.strip_prefix("yes:")?;
        Some(rest.replace("\\:", ":")).filter(|s| !s.is_empty())
    })
}

/// `netsh wlan show interfaces` → a line `    SSID                   : MyNetwork`
pub fn parse_netsh(out: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let (key, val) = l.split_once(" : ").or_else(|| l.split_once(':'))?;
        (key.trim() == "SSID").then(|| val.trim().to_string()).filter(|s| !s.is_empty())
    })
}

/// `networksetup -getairportnetwork en0` → "Current Wi-Fi Network: MyNetwork"
pub fn parse_networksetup(out: &str) -> Option<String> {
    let rest = out.trim().strip_prefix("Current Wi-Fi Network:")?;
    Some(rest.trim().to_string()).filter(|s| !s.is_empty() && s != "<redacted>")
}

pub fn current_ssid() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("nmcli").args(["-t", "-f", "active,ssid", "dev", "wifi"]).output().ok()?;
        parse_nmcli(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(target_os = "macos")]
    {
        ["en0", "en1"].iter().find_map(|dev| {
            let out = Command::new("networksetup").args(["-getairportnetwork", dev]).output().ok()?;
            parse_networksetup(&String::from_utf8_lossy(&out.stdout))
        })
    }
    #[cfg(windows)]
    {
        let out = Command::new("netsh").args(["wlan", "show", "interfaces"]).creation_flags(0x0800_0000).output().ok()?;
        parse_netsh(&String::from_utf8_lossy(&out.stdout))
    }
}

pub fn is_trusted(ssid: &str, list: &str) -> bool {
    list.split([',', '\n']).map(str::trim).any(|t| !t.is_empty() && t.eq_ignore_ascii_case(ssid))
}

/// Starts the background watcher (checks the Wi-Fi name every 8 seconds).
pub fn start(app: AppHandle) {
    thread::spawn(move || {
        let mut last: Option<Option<String>> = None;
        loop {
            thread::sleep(Duration::from_secs(8));
            let now = current_ssid();
            if last.as_ref() == Some(&now) {
                continue;
            }
            last = Some(now.clone());
            if let Some(ssid) = now {
                react(&app, &ssid);
            }
        }
    });
}

fn react(app: &AppHandle, ssid: &str) {
    let state = app.state::<AppState>();
    let settings = state.settings.lock().unwrap().clone();
    let name = settings.wifi_connection.clone();
    if !settings.wifi_rules || name.is_empty() {
        return;
    }
    let Some(path) = state.profiles.lock().unwrap().get(&name).cloned() else { return };
    let active = state.mgr.conns.lock().unwrap().contains_key(&name);
    if is_trusted(ssid, &settings.trusted_networks) {
        if active && state.mgr.auto_started.lock().unwrap().remove(&name) {
            vpn::disconnect(app, &state.mgr, &name, false);
        }
        return;
    }
    if active {
        return;
    }
    let saved = state.mgr.opts.lock().unwrap().get(&name).is_some_and(|o| o.saved_login);
    let saved_key = state.mgr.opts.lock().unwrap().get(&name).is_some_and(|o| o.saved_key);
    if (store::needs_auth(&path) && !saved) || (store::needs_key_pass(&path) && !saved_key) {
        // cannot log in without asking: show the window so the person can
        crate::tray::show_window(app);
        let _ = tauri::Emitter::emit(app, "tray-toggle", serde_json::json!({ "name": name }));
        return;
    }
    let creds = if store::needs_auth(&path) { crate::secrets::load(&name) } else { None };
    state.mgr.auto_started.lock().unwrap().insert(name.clone());
    vpn::load_saved_key(&state.mgr, &name);
    if let Err(e) = vpn::connect(app, &state.mgr, &state.dir, &name, &path, creds, &settings) {
        state.mgr.auto_started.lock().unwrap().remove(&name);
        let _ = tauri::Emitter::emit(app, "app-error", serde_json::json!({ "message": e }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_ssid_from_each_systems_tool() {
        assert_eq!(parse_nmcli("no:Other\nyes:Home\\:5G\n").as_deref(), Some("Home:5G"));
        assert_eq!(parse_nmcli("no:Other\n"), None);
        let netsh = "Name : Wi-Fi\n    SSID                   : Cafe Wifi\n    BSSID                  : aa:bb\n";
        assert_eq!(parse_netsh(netsh).as_deref(), Some("Cafe Wifi"));
        assert_eq!(parse_netsh("    BSSID                  : aa:bb\n"), None);
        assert_eq!(parse_networksetup("Current Wi-Fi Network: Airport 1\n").as_deref(), Some("Airport 1"));
        assert_eq!(parse_networksetup("You are not associated with an AirPort network.\n"), None);
        assert_eq!(parse_networksetup("Current Wi-Fi Network: <redacted>\n"), None);
    }

    #[test]
    fn matches_trusted_networks_ignoring_case_and_spaces() {
        assert!(is_trusted("Home", "home, Work\nOffice"));
        assert!(is_trusted("Office", "home, Work\nOffice"));
        assert!(!is_trusted("Cafe", "home, Work"));
        assert!(!is_trusted("Cafe", ""));
    }
}
