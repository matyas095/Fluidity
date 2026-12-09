//! Persistent settings/profiles and config-file sniffing.
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Settings {
    pub theme: String,
    pub autoconnect: String,
    pub disconnect_on_quit: bool,
    pub confirm_disconnect: bool,
    pub openvpn_bin: String,
    pub extra_args: String,
    pub check_updates: bool,
    pub update_repo: String,
    pub skipped_version: String,
    pub close_to_tray: bool,
    pub auto_reconnect: bool,
    pub dns_helper: bool,
    pub language: String,
    pub notifications: bool,
    pub trusted_networks: String,
    pub wifi_connection: String,
    pub wifi_rules: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            autoconnect: String::new(),
            disconnect_on_quit: true,
            confirm_disconnect: false,
            openvpn_bin: "openvpn".into(),
            extra_args: String::new(),
            check_updates: true,
            update_repo: String::new(),
            skipped_version: String::new(),
            close_to_tray: true,
            auto_reconnect: true,
            dns_helper: true,
            language: "auto".into(),
            notifications: true,
            trusted_networks: String::new(),
            wifi_connection: String::new(),
            wifi_rules: false,
        }
    }
}

/// name -> path of the config file
pub type Profiles = BTreeMap<String, String>;

pub fn load_json<T: DeserializeOwned + Default>(path: &Path) -> T {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    fs::write(path, text).map_err(|e| e.to_string())
}

/// A WireGuard config has an [Interface] section with a PrivateKey.
pub fn looks_like_wireguard(text: &str) -> bool {
    let low = text.to_lowercase().replace(' ', "");
    low.contains("[interface]") && low.contains("privatekey")
}

pub fn is_wireguard(path: &str) -> bool {
    fs::read_to_string(path).map(|t| looks_like_wireguard(&t)).unwrap_or(false)
}

/// True when the OpenVPN config has a bare `auth-user-pass` directive.
pub fn needs_auth(path: &str) -> bool {
    if is_wireguard(path) {
        return false;
    }
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .any(|l| {
            let l = l.split('#').next().unwrap_or("").split(';').next().unwrap_or("");
            let parts: Vec<&str> = l.split_whitespace().collect();
            parts.len() == 1 && parts[0] == "auth-user-pass"
        })
}

/// True when the private key is password-protected and the config has no `askpass`: OpenVPN would then
/// wait for a passphrase on a console that does not exist and hang silently.
pub fn needs_key_pass(path: &str) -> bool {
    if is_wireguard(path) {
        return false;
    }
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut key_file = None;
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("").split(';').next().unwrap_or("");
        let parts: Vec<&str> = l.split_whitespace().collect();
        match parts.first() {
            Some(&"askpass") => return false,
            Some(&"key") if parts.len() >= 2 => key_file = Some(parts[1].trim_matches('"').to_string()),
            _ => {}
        }
    }
    let encrypted = |t: &str| t.contains("ENCRYPTED PRIVATE KEY") || t.contains("Proc-Type: 4,ENCRYPTED");
    if encrypted(&text) {
        return true;
    }
    key_file.is_some_and(|f| {
        let p = Path::new(path).parent().unwrap_or(Path::new(".")).join(f);
        fs::read_to_string(p).is_ok_and(|t| encrypted(&t))
    })
}

/// A valid, short interface/file name (WireGuard limits it to 15 chars).
pub fn iface_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| if c.is_alphanumeric() || "_=+.-".contains(c) { c } else { '_' })
        .collect();
    let clean = if clean.is_empty() { "vpn0".to_string() } else { clean };
    clean.chars().take(15).collect()
}

/// Minimal shell-style splitter for the "extra arguments" setting.
pub fn split_args(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut has) = (Vec::new(), String::new(), None::<char>, false);
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"') | (None, '\'') => {
                quote = Some(c);
                has = true;
            }
            (None, c) if c.is_whitespace() => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// OpenVPN directives whose first argument is a file that must travel with the config.
const FILE_DIRECTIVES: &[&str] = &[
    "ca", "cert", "key", "dh", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify",
    "extra-certs", "secret", "auth-user-pass", "askpass", "http-proxy-user-pass",
];

/// A folder name that is safe on every OS.
pub fn safe_dirname(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| if c.is_alphanumeric() || " _=+.-()".contains(c) { c } else { '_' })
        .collect();
    let s = s.trim().trim_matches('.').to_string();
    if s.is_empty() { "connection".into() } else { s }
}

fn set_private(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = p;
}

/// Copy `src` (and, for OpenVPN, every file it references) into `dest` and point the
/// copied config at the copies. Returns the new config path and a list of warnings.
pub fn import_copy(src: &Path, dest: &Path) -> Result<(PathBuf, Vec<String>), String> {
    fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    let fname = src.file_name().ok_or("bad file name")?;
    let dst_cfg = dest.join(fname);
    let mut warnings = Vec::new();

    if is_wireguard(&src.to_string_lossy()) {
        fs::copy(src, &dst_cfg).map_err(|e| e.to_string())?;
        set_private(&dst_cfg);
        return Ok((dst_cfg, warnings));
    }

    let text = fs::read_to_string(src).map_err(|e| e.to_string())?;
    let base = src.parent().unwrap_or_else(|| Path::new("."));
    let mut copied: HashMap<PathBuf, String> = HashMap::new();
    let mut taken: HashSet<String> = HashSet::new();
    taken.insert(fname.to_string_lossy().to_string());
    let mut out = String::new();
    let mut in_block = false;

    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("</") {
            in_block = false;
        } else if t.starts_with('<') && t.ends_with('>') && !t.contains(' ') {
            in_block = true;
        } else if !in_block && !t.starts_with('#') && !t.starts_with(';') {
            let code = line.split('#').next().unwrap_or("");
            let toks = split_args(code);
            if toks.len() >= 2 && FILE_DIRECTIVES.contains(&toks[0].as_str()) {
                let raw = toks[1].as_str();
                if raw != "[inline]" && raw != "stdin" {
                    let p = Path::new(raw);
                    let abs = if p.is_absolute() { p.to_path_buf() } else { base.join(p) };
                    if abs.is_file() {
                        let name = copied.entry(abs.clone()).or_insert_with(|| {
                            let orig = abs.file_name().unwrap().to_string_lossy().to_string();
                            let mut n = orig.clone();
                            let mut i = 2;
                            while taken.contains(&n) {
                                n = format!("{i}-{orig}");
                                i += 1;
                            }
                            taken.insert(n.clone());
                            n
                        });
                        let target = dest.join(&*name);
                        fs::copy(&abs, &target).map_err(|e| format!("{}: {e}", abs.display()))?;
                        set_private(&target);
                        let rest = toks[2..].join(" ");
                        out.push_str(&format!("{} \"{}\" {}\n", toks[0], name, rest).replace("\" \n", "\"\n"));
                        continue;
                    } else {
                        warnings.push(format!("{} not found: {}", toks[0], abs.display()));
                    }
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    fs::write(&dst_cfg, out).map_err(|e| e.to_string())?;
    set_private(&dst_cfg);
    Ok((dst_cfg, warnings))
}

/// Recursively copy a folder (used to duplicate a stored connection).
pub fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let target = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &target)?;
        } else {
            fs::copy(e.path(), &target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("visc-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn copies_referenced_files_and_rewrites_paths() {
        let root = tmp("ovpn");
        let src = root.join("src");
        fs::create_dir_all(src.join("keys")).unwrap();
        fs::write(src.join("keys/ca.crt"), "CA").unwrap();
        fs::write(src.join("client.key"), "KEY").unwrap();
        fs::write(
            src.join("my vpn.ovpn"),
            "client\nremote x 1194\nca keys/ca.crt\nkey \"client.key\" # comment\nauth-user-pass\n\
             cert missing.crt\n<cert>\ncert not-a-path\n</cert>\n",
        )
        .unwrap();
        let (cfg, warnings) = import_copy(&src.join("my vpn.ovpn"), &root.join("dest")).unwrap();
        let out = fs::read_to_string(&cfg).unwrap();
        assert!(out.contains("ca \"ca.crt\""), "{out}");
        assert!(out.contains("key \"client.key\""), "{out}");
        assert!(out.contains("\nauth-user-pass\n"), "bare auth-user-pass untouched: {out}");
        assert!(out.contains("cert missing.crt"), "missing file left as is: {out}");
        assert!(out.contains("cert not-a-path"), "inline block untouched: {out}");
        assert_eq!(fs::read_to_string(root.join("dest/ca.crt")).unwrap(), "CA");
        assert_eq!(fs::read_to_string(root.join("dest/client.key")).unwrap(), "KEY");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(needs_auth(&cfg.to_string_lossy()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn copies_wireguard_and_detects_it() {
        let root = tmp("wg");
        let f = root.join("wg0.conf");
        fs::write(&f, "[Interface]\nPrivateKey = abc\n[Peer]\nPublicKey = x\n").unwrap();
        let (cfg, w) = import_copy(&f, &root.join("dest")).unwrap();
        assert!(w.is_empty());
        assert!(is_wireguard(&cfg.to_string_lossy()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_a_password_protected_key() {
        let d = std::env::temp_dir().join(format!("fluidity-key-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let w = |n: &str, t: &str| { let p = d.join(n); std::fs::write(&p, t).unwrap(); p.to_string_lossy().to_string() };
        assert!(needs_key_pass(&w("a.ovpn", "client\n<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n</key>\n")));
        assert!(!needs_key_pass(&w("b.ovpn", "client\n<key>\n-----BEGIN PRIVATE KEY-----\nx\n</key>\n")));
        assert!(!needs_key_pass(&w("c.ovpn", "client\naskpass pw.txt\n<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n</key>\n")));
        w("k.pem", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n");
        assert!(needs_key_pass(&w("d.ovpn", "client\nkey k.pem\n")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn helpers() {
        assert_eq!(iface_name("my vpn: Berlin #1 long name here"), "my_vpn__Berlin_");
        assert_eq!(safe_dirname("a/b:c"), "a_b_c");
        assert_eq!(split_args(r#"--a "b c" 'd e' f"#), vec!["--a", "b c", "d e", "f"]);
    }
}
