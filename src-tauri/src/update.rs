//! Update check against the GitHub releases of the project, and the install of a newer version.
//!
//! The release files are the ones built by .github/workflows/release.yml:
//!   Fluidity_<ver>_1-Windows_x64-setup.exe, …_2-Linux_x64.{AppImage,deb,rpm},
//!   …_3-macOS-Apple-Silicon.dmg, …_4-macOS-Intel.dmg  (+ SHA256SUMS when the release was signed)
use crate::{store::Settings, vpn};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Duration,
};
use tauri::{AppHandle, Emitter};

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
/// Set by CI (FLUIDITY_REPO=owner/repo) so a released build knows where its updates live.
const BUILD_REPO: Option<&str> = option_env!("FLUIDITY_REPO");

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
    pub sha_url: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub newer: bool,
    pub notes: String,
    pub page: String,
    pub asset: Option<Asset>,
    /// installer | deb | rpm | appimage | dmg: how this copy of the app gets replaced
    pub method: &'static str,
}

pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let core = s.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    Some((it.next()??, it.next()??, it.next().unwrap_or(Some(0))?))
}

fn valid_repo(r: &str) -> bool {
    let mut parts = r.split('/');
    let ok = |p: &str| {
        !p.is_empty() && !p.starts_with('.') && p.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None) if ok(a) && ok(b))
}

fn repo(settings: &Settings) -> Option<String> {
    let custom = settings.update_repo.trim();
    if valid_repo(custom) {
        return Some(custom.into());
    }
    BUILD_REPO.filter(|r| valid_repo(r)).map(|r| r.to_string())
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .user_agent(&format!("Fluidity/{CURRENT}"))
        .build()
}

pub fn method() -> &'static str {
    if cfg!(windows) {
        "installer"
    } else if cfg!(target_os = "macos") {
        "dmg"
    } else if std::env::var_os("APPIMAGE").is_some() {
        "appimage"
    } else if Path::new("/usr/bin/dpkg").exists() {
        "deb"
    } else if Path::new("/usr/bin/rpm").exists() {
        "rpm"
    } else {
        "appimage"
    }
}

fn wanted_suffix(method: &str) -> &'static str {
    match method {
        "installer" => "Windows_x64-setup.exe",
        "deb" => "Linux_x64.deb",
        "rpm" => "Linux_x64.rpm",
        "dmg" if cfg!(target_arch = "aarch64") => "Apple-Silicon.dmg",
        "dmg" => "Intel.dmg",
        _ => "Linux_x64.AppImage",
    }
}

fn pick_asset(assets: &[Value], method: &str) -> Option<Asset> {
    let find = |pred: &dyn Fn(&str) -> bool| {
        assets.iter().find(|a| a["name"].as_str().is_some_and(pred))
    };
    let suffix = wanted_suffix(method);
    let a = find(&|n| n.ends_with(suffix))?;
    Some(Asset {
        name: a["name"].as_str()?.into(),
        url: a["browser_download_url"].as_str()?.into(),
        size: a["size"].as_u64().unwrap_or(0),
        sha_url: find(&|n| n == "SHA256SUMS").and_then(|s| s["browser_download_url"].as_str().map(String::from)),
    })
}

pub fn check(settings: &Settings) -> Result<UpdateInfo, String> {
    let repo = repo(settings).ok_or("No update source is set. Enter owner/repo in Advanced → Update repository.")?;
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let json: Value = match agent().get(&url).set("Accept", "application/vnd.github+json").call() {
        Ok(r) => r.into_json().map_err(|e| e.to_string())?,
        Err(ureq::Error::Status(404, _)) => return Err(format!("{repo} has no published release yet.")),
        Err(e) => return Err(format!("Could not reach GitHub: {e}")),
    };
    let latest = json["tag_name"].as_str().ok_or("unexpected answer from GitHub")?.trim_start_matches('v').to_string();
    let newer = match (parse_version(&latest), parse_version(CURRENT)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    };
    let method = method();
    Ok(UpdateInfo {
        current: CURRENT.into(),
        newer,
        notes: json["body"].as_str().unwrap_or("").into(),
        page: json["html_url"].as_str().unwrap_or("").into(),
        asset: json["assets"].as_array().and_then(|a| pick_asset(a, method)),
        latest,
        method,
    })
}

// ---------- download & verify ----------

fn download(app: &AppHandle, asset: &Asset, dest: &Path) -> Result<(), String> {
    let resp = agent().get(&asset.url).call().map_err(|e| format!("download failed: {e}"))?;
    let total = resp
        .header("Content-Length")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(asset.size);
    let mut reader = resp.into_reader();
    let mut file = fs::File::create(dest).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let (mut buf, mut done, mut last) = (vec![0u8; 64 * 1024], 0u64, 0u64);
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("download failed: {e}"))?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        hasher.update(&buf[..n]);
        done += n as u64;
        if done - last > 256 * 1024 || done == total {
            last = done;
            let _ = app.emit("update-progress", serde_json::json!({ "done": done, "total": total }));
        }
    }
    file.flush().map_err(|e| e.to_string())?;
    let got = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>();

    // When the release carries SHA256SUMS, the file must match it.
    if let Some(sha_url) = &asset.sha_url {
        let sums = agent()
            .get(sha_url)
            .call()
            .map_err(|e| format!("could not fetch SHA256SUMS: {e}"))?
            .into_string()
            .map_err(|e| e.to_string())?;
        if let Some(expected) = expected_hash(&sums, &asset.name) {
            if !expected.eq_ignore_ascii_case(&got) {
                let _ = fs::remove_file(dest);
                return Err("The downloaded file does not match SHA256SUMS: refusing to install it.".into());
            }
        }
    }
    Ok(())
}

pub fn expected_hash(sums: &str, file: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (hash, name) = l.split_once(char::is_whitespace)?;
        (name.trim().trim_start_matches('*') == file).then(|| hash.to_string())
    })
}

// ---------- install ----------

fn run_checked(mut cmd: Command, what: &str) -> Result<(), String> {
    let out = cmd.output().map_err(|e| format!("{what}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr);
        Err(format!("{what} failed ({}): {}", out.status, msg.lines().last().unwrap_or("")))
    }
}

/// Downloads the asset and replaces this app with it. Active VPN connections are closed first.
pub fn install(app: &AppHandle, mgr: &Arc<vpn::Manager>, asset: &Asset) -> Result<String, String> {
    if asset.name.contains('/') || asset.name.contains('\\') || asset.name.contains("..") {
        return Err("unsafe file name in the release".into());
    }
    let dir: PathBuf = std::env::temp_dir().join(format!("fluidity-update-{}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let file = dir.join(&asset.name);
    download(app, asset, &file)?;
    let method = method();

    vpn::disconnect_all(app, mgr);

    match method {
        "installer" => {
            Command::new(&file).spawn().map_err(|e| format!("could not start the installer: {e}"))?;
            app.exit(0);
            Ok("The installer was started.".into())
        }
        "deb" => {
            let mut c = Command::new("pkexec");
            if Path::new("/usr/bin/apt-get").exists() {
                c.args(["apt-get", "install", "-y"]).arg(&file);
            } else {
                c.args(["dpkg", "-i"]).arg(&file);
            }
            run_checked(c, "installing the .deb")?;
            let _ = fs::remove_dir_all(&dir);
            app.restart()
        }
        "rpm" => {
            let mut c = Command::new("pkexec");
            if Path::new("/usr/bin/dnf").exists() {
                c.args(["dnf", "install", "-y"]).arg(&file);
            } else {
                c.args(["rpm", "-U", "--force"]).arg(&file);
            }
            run_checked(c, "installing the .rpm")?;
            let _ = fs::remove_dir_all(&dir);
            app.restart()
        }
        "appimage" => {
            let target = std::env::var_os("APPIMAGE")
                .map(PathBuf::from)
                .ok_or("not running from an AppImage: download it from the release page instead")?;
            let staged = target.with_extension("AppImage.new");
            fs::copy(&file, &staged).map_err(|e| format!("cannot write next to {}: {e}", target.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
            }
            fs::rename(&staged, &target).map_err(|e| e.to_string())?;
            let _ = fs::remove_dir_all(&dir);
            Command::new(&target).spawn().map_err(|e| e.to_string())?;
            app.exit(0);
            Ok("Restarting.".into())
        }
        _ => {
            // macOS: open the disk image; the person drags the app to Applications
            run_checked({ let mut c = Command::new("open"); c.arg(&file); c }, "opening the disk image")?;
            Ok("The disk image was opened: drag Fluidity to Applications, then restart it.".into())
        }
    }
}

pub fn open_url(url: &str) -> Result<(), String> {
    if !url.starts_with("https://github.com/") {
        return Err("only github.com links can be opened".into());
    }
    #[cfg(target_os = "macos")]
    let mut c = { let mut c = Command::new("open"); c.arg(url); c };
    #[cfg(windows)]
    let mut c = {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd");
        c.args(["/C", "start", "", url]).creation_flags(0x0800_0000);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut c = { let mut c = Command::new("xdg-open"); c.arg(url); c };
    c.spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("2.0"), Some((2, 0, 0)));
        assert_eq!(parse_version("1.10.0-beta.1"), Some((1, 10, 0)));
        assert!(parse_version("1.10.0") > parse_version("1.9.9"));
        assert_eq!(parse_version("nonsense"), None);
    }

    #[test]
    fn validates_repo_names() {
        assert!(valid_repo("matyas095/Fluidity"));
        assert!(!valid_repo("matyas095"));
        assert!(!valid_repo("a/b/c"));
        assert!(!valid_repo("../etc"));
        assert!(!valid_repo("a/b c"));
    }

    #[test]
    fn picks_the_right_file_and_checksums() {
        let assets: Vec<Value> = serde_json::from_str(
            r#"[{"name":"Fluidity_1.1.0_1-Windows_x64-setup.exe","browser_download_url":"https://x/win","size":5},
                {"name":"Fluidity_1.1.0_2-Linux_x64.deb","browser_download_url":"https://x/deb","size":6},
                {"name":"Fluidity_1.1.0_2-Linux_x64.AppImage","browser_download_url":"https://x/ai","size":7},
                {"name":"SHA256SUMS","browser_download_url":"https://x/sums","size":1}]"#,
        )
        .unwrap();
        let deb = pick_asset(&assets, "deb").unwrap();
        assert_eq!(deb.url, "https://x/deb");
        assert_eq!(deb.sha_url.as_deref(), Some("https://x/sums"));
        assert_eq!(pick_asset(&assets, "installer").unwrap().url, "https://x/win");
        assert!(pick_asset(&assets, "rpm").is_none());
        let sums = "abc123  Fluidity_1.1.0_2-Linux_x64.deb\nff00 *other.bin\n";
        assert_eq!(expected_hash(sums, "Fluidity_1.1.0_2-Linux_x64.deb").as_deref(), Some("abc123"));
        assert_eq!(expected_hash(sums, "other.bin").as_deref(), Some("ff00"));
        assert_eq!(expected_hash(sums, "missing"), None);
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;

    /// Run with: cargo test -- --ignored   (talks to the real GitHub API)
    #[test]
    #[ignore]
    fn reads_the_latest_release_of_a_public_repo() {
        let mut s = Settings::default();
        s.update_repo = "cli/cli".into();
        let info = check(&s).expect("GitHub answered");
        println!("latest = {}, assets pick = {:?}", info.latest, info.asset.as_ref().map(|a| &a.name));
        assert!(info.newer, "cli/cli is far above 1.0.0");
        let mut none = Settings::default();
        none.update_repo = "matyas095-does-not-exist/nothing".into();
        assert!(check(&none).unwrap_err().contains("no published release"));
    }
}
