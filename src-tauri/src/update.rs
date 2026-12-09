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
/// The public key that signs releases (SHA256SUMS.asc). Empty = no signature is required.
const SIGNING_KEY: &str = include_str!("../update-signing-key.asc");
/// Set by CI (FLUIDITY_REPO=owner/repo) so a released build knows where its updates live.
const BUILD_REPO: Option<&str> = option_env!("FLUIDITY_REPO");

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
    pub sha_url: Option<String>,
    pub sig_url: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub newer: bool,
    pub notes: String,
    pub page: String,
    pub asset: Option<Asset>,
    /// this build requires a signed release (a signing key is built in)
    pub signature_required: bool,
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

fn api_base() -> String {
    #[cfg(any(test, debug_assertions))]
    if let Ok(b) = std::env::var("FLUIDITY_API_BASE") {
        return b;
    }
    "https://api.github.com".into()
}

fn signing_key() -> String {
    #[cfg(any(test, debug_assertions))]
    if let Ok(k) = std::env::var("FLUIDITY_SIGNING_KEY") {
        return k;
    }
    SIGNING_KEY
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Checks the detached ASCII-armored signature `sig_armor` over `data` against the armored public key.
pub fn verify_signature(key_armor: &str, data: &[u8], sig_armor: &str) -> Result<(), String> {
    use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
    let (key, _) = SignedPublicKey::from_string(key_armor).map_err(|e| format!("the built-in signing key is unreadable: {e}"))?;
    let (sig, _) = DetachedSignature::from_string(sig_armor).map_err(|e| format!("the signature is unreadable: {e}"))?;
    sig.verify(&key, data).map_err(|e| format!("the signature does not match: {e}"))
}

fn fetch_bytes(url: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    agent()
        .get(url)
        .call()
        .map_err(|e| format!("could not fetch {url}: {e}"))?
        .into_reader()
        .take(1 << 20)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    Ok(buf)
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
        sig_url: find(&|n| n == "SHA256SUMS.asc").and_then(|s| s["browser_download_url"].as_str().map(String::from)),
    })
}

pub fn check(settings: &Settings) -> Result<UpdateInfo, String> {
    let repo = repo(settings).ok_or("No update source is set. Enter owner/repo in Advanced → Update repository.")?;
    let url = format!("{}/repos/{repo}/releases/latest", api_base());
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
        signature_required: !signing_key().trim().is_empty(),
        latest,
        method,
    })
}

// ---------- download & verify ----------

fn download(asset: &Asset, dest: &Path, progress: &mut dyn FnMut(u64, u64)) -> Result<(), String> {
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
            progress(done, total);
        }
    }
    file.flush().map_err(|e| e.to_string())?;
    let got = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>();

    // Verification. With a signing key built in the release MUST carry a SHA256SUMS signed by it;
    // without one, SHA256SUMS is still checked when the release has it.
    let key = signing_key();
    let key_present = !key.trim().is_empty();
    if key_present || asset.sha_url.is_some() {
        let fail = |msg: &str| {
            let _ = fs::remove_file(dest);
            Err(msg.to_string())
        };
        let Some(sha_url) = &asset.sha_url else {
            return fail("This release has no SHA256SUMS: refusing to install an unverified file.");
        };
        let sums = fetch_bytes(sha_url)?;
        if key_present {
            let Some(sig_url) = &asset.sig_url else {
                return fail("This release is not signed (no SHA256SUMS.asc): refusing to install it.");
            };
            let sig = String::from_utf8_lossy(&fetch_bytes(sig_url)?).to_string();
            if let Err(e) = verify_signature(&key, &sums, &sig) {
                return fail(&format!("Signature check failed: {e}. Refusing to install."));
            }
        }
        match expected_hash(&String::from_utf8_lossy(&sums), &asset.name) {
            Some(expected) if expected.eq_ignore_ascii_case(&got) => {}
            Some(_) => return fail("The downloaded file does not match SHA256SUMS: refusing to install it."),
            None if key_present => return fail("The signed SHA256SUMS does not list this file: refusing to install it."),
            None => {}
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
    download(asset, &file, &mut |done, total| {
        let _ = app.emit("update-progress", serde_json::json!({ "done": done, "total": total }));
    })?;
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
            replace_appimage(&file, &target)?;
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

/// Replaces the AppImage at `target` with the file at `new` (copied next to it first, then renamed
/// over it, so a failure half-way never leaves a broken app behind).
pub fn replace_appimage(new: &Path, target: &Path) -> Result<(), String> {
    let staged = target.with_extension("AppImage.new");
    fs::copy(new, &staged).map_err(|e| format!("cannot write next to {}: {e}", target.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
    }
    fs::rename(&staged, target).map_err(|e| {
        let _ = fs::remove_file(&staged);
        e.to_string()
    })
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
        let s = Settings { update_repo: "cli/cli".into(), ..Default::default() };
        let info = check(&s).expect("GitHub answered");
        println!("latest = {}, assets pick = {:?}", info.latest, info.asset.as_ref().map(|a| &a.name));
        assert!(info.newer, "cli/cli is far above 1.0.0");
        let none = Settings { update_repo: "matyas095-does-not-exist/nothing".into(), ..Default::default() };
        assert!(check(&none).unwrap_err().contains("no published release"));
    }
}

#[cfg(test)]
mod local_server_tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    const BODY: &[u8] = b"pretend this is an installer";
    const SUMS: &[u8] = include_bytes!("../fixtures/SHA256SUMS");
    const SIG: &[u8] = include_bytes!("../fixtures/SHA256SUMS.asc");
    const KEY: &str = include_str!("../fixtures/test-key.asc");
    const NAMES: [&str; 6] = [
        "Fluidity_9.9.9_1-Windows_x64-setup.exe",
        "Fluidity_9.9.9_2-Linux_x64.AppImage",
        "Fluidity_9.9.9_2-Linux_x64.deb",
        "Fluidity_9.9.9_2-Linux_x64.rpm",
        "Fluidity_9.9.9_3-macOS-Apple-Silicon.dmg",
        "Fluidity_9.9.9_4-macOS-Intel.dmg",
    ];

    fn sha(b: &[u8]) -> String {
        Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A tiny HTTP server that plays GitHub: releases/latest, the file and the signed checksums.
    fn fake_github() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let b = base.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut first = String::new();
                BufReader::new(&stream).read_line(&mut first).ok();
                let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut tampered = SUMS.to_vec();
                tampered[0] = if tampered[0] == b'a' { b'b' } else { b'a' };
                let plain: String = NAMES.iter().map(|n| format!("{}  {n}\n", sha(BODY))).collect();
                let (status, ctype, body): (&str, &str, Vec<u8>) = match path.as_str() {
                    "/repos/test/app/releases/latest" | "/repos/test/unsigned/releases/latest" => {
                        let mut assets: Vec<_> = NAMES
                            .iter()
                            .map(|n| serde_json::json!({"name": n, "browser_download_url": format!("{b}/dl/file"), "size": BODY.len()}))
                            .collect();
                        let signed = path.contains("/app/");
                        assets.push(serde_json::json!({"name": "SHA256SUMS", "browser_download_url": format!("{b}/dl/{}", if signed { "sums" } else { "plain" }), "size": 1}));
                        if signed {
                            assets.push(serde_json::json!({"name": "SHA256SUMS.asc", "browser_download_url": format!("{b}/dl/sums.asc"), "size": 1}));
                        }
                        let j = serde_json::json!({"tag_name": "v9.9.9", "body": "notes", "html_url": "https://github.com/test/app/releases/tag/v9.9.9", "assets": assets});
                        ("200 OK", "application/json", j.to_string().into_bytes())
                    }
                    "/repos/test/empty/releases/latest" => ("404 Not Found", "text/plain", b"{}".to_vec()),
                    "/dl/file" => ("200 OK", "application/octet-stream", BODY.to_vec()),
                    "/dl/other" => ("200 OK", "application/octet-stream", b"a different file".to_vec()),
                    "/dl/sums" => ("200 OK", "text/plain", SUMS.to_vec()),
                    "/dl/sums.asc" => ("200 OK", "text/plain", SIG.to_vec()),
                    "/dl/tampered" => ("200 OK", "text/plain", tampered),
                    "/dl/plain" => ("200 OK", "text/plain", plain.into_bytes()),
                    _ => ("404 Not Found", "text/plain", Vec::new()),
                };
                let head = format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        base
    }

    #[test]
    fn the_fixture_signature_is_valid_and_tampering_is_caught() {
        verify_signature(KEY, SUMS, std::str::from_utf8(SIG).unwrap()).unwrap();
        let mut bad = SUMS.to_vec();
        bad[3] ^= 1;
        assert!(verify_signature(KEY, &bad, std::str::from_utf8(SIG).unwrap()).is_err());
        assert!(verify_signature(KEY, SUMS, "not a signature").is_err());
    }

    #[test]
    fn update_flow_against_a_local_fake_github() {
        let base = fake_github();
        std::env::set_var("FLUIDITY_API_BASE", &base);
        std::env::remove_var("FLUIDITY_SIGNING_KEY"); // first: a build with no signing key
        let tmp = std::env::temp_dir().join(format!("fluidity-upd-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // 1. a newer release is found, with the right file for this system and its checksums
        let s = Settings { update_repo: "test/app".into(), ..Default::default() };
        let info = check(&s).unwrap();
        assert!(info.newer && !info.signature_required);
        assert_eq!(info.latest, "9.9.9");
        let asset = info.asset.clone().expect("a file for this system");
        assert!(asset.name.starts_with("Fluidity_9.9.9_"));
        assert_eq!(asset.sig_url.as_deref(), Some(format!("{base}/dl/sums.asc").as_str()));

        // 2. no signing key: SHA256SUMS alone is enough, progress is reported, the file is intact
        let dest = tmp.join(&asset.name);
        let mut last = (0, 0);
        download(&asset, &dest, &mut |d, t| last = (d, t)).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), BODY);
        assert_eq!(last, (BODY.len() as u64, BODY.len() as u64));
        let other = Asset { url: format!("{base}/dl/other"), ..asset.clone() };
        let d2 = tmp.join("other");
        assert!(download(&other, &d2, &mut |_, _| {}).unwrap_err().contains("does not match SHA256SUMS"));
        assert!(!d2.exists(), "a rejected file must not stay on disk");

        // 3. with a signing key built in
        std::env::set_var("FLUIDITY_SIGNING_KEY", KEY);
        assert!(check(&s).unwrap().signature_required);
        let d3 = tmp.join("signed");
        download(&asset, &d3, &mut |_, _| {}).expect("a correctly signed release installs");
        // a file that differs from what the signed sums list
        let wrong_file = Asset { url: format!("{base}/dl/other"), ..asset.clone() };
        let d4 = tmp.join("wrongfile");
        assert!(download(&wrong_file, &d4, &mut |_, _| {}).unwrap_err().contains("does not match"));
        assert!(!d4.exists());
        // sums that were altered after signing
        let tampered = Asset { sha_url: Some(format!("{base}/dl/tampered")), ..asset.clone() };
        let d5 = tmp.join("tampered");
        let e = download(&tampered, &d5, &mut |_, _| {}).unwrap_err();
        assert!(e.contains("Signature check failed"), "{e}");
        assert!(!d5.exists());
        // a release with no signature at all is refused when a key is built in
        let unsigned_info = check(&Settings { update_repo: "test/unsigned".into(), ..Default::default() }).unwrap();
        let unsigned = unsigned_info.asset.unwrap();
        assert!(unsigned.sig_url.is_none());
        let d6 = tmp.join("unsigned");
        assert!(download(&unsigned, &d6, &mut |_, _| {}).unwrap_err().contains("not signed"));
        assert!(!d6.exists());
        std::env::remove_var("FLUIDITY_SIGNING_KEY");

        // 4. no release yet is a clear message
        let empty = Settings { update_repo: "test/empty".into(), ..Default::default() };
        assert!(check(&empty).unwrap_err().contains("no published release"));

        // 5. the AppImage swap replaces the old file with the new one (executable)
        let target = tmp.join("Fluidity.AppImage");
        fs::write(&target, b"old version").unwrap();
        replace_appimage(&dest, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), BODY);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o111, 0o111);
        }
        assert!(!tmp.join("Fluidity.AppImage.new").exists(), "no staging file left behind");
        let _ = fs::remove_dir_all(&tmp);
    }
}
