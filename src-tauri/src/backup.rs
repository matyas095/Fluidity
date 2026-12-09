//! Encrypted backup of all connections (their files and options) in one file.
//! Format: "FLDBK1\0\0" + 16-byte salt + 12-byte nonce + AES-256-GCM(JSON), key = PBKDF2-SHA256(password).
//! Saved logins stay in the keychain and are not part of a backup.
use crate::{opts::ProfileOpts, store::Profiles};
use aes_gcm::{aead::{Aead, KeyInit, OsRng}, aead::rand_core::RngCore, Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{collections::BTreeMap, fs, path::Path};

const MAGIC: &[u8; 8] = b"FLDBK1\0\0";
const ROUNDS: u32 = 600_000;

#[derive(Serialize, Deserialize)]
struct Bundle {
    version: u32,
    profiles: Vec<BProfile>,
    opts: BTreeMap<String, ProfileOpts>,
}
#[derive(Serialize, Deserialize)]
struct BProfile {
    name: String,
    config: String,
    files: Vec<BFile>,
}
#[derive(Serialize, Deserialize)]
struct BFile {
    name: String,
    data: String,
}

fn key_for(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ROUNDS, &mut key);
    key
}

fn encrypt(plain: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let (mut salt, mut nonce) = ([0u8; 16], [0u8; 12]);
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new_from_slice(&key_for(password, &salt)).map_err(|e| e.to_string())?;
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), plain).map_err(|e| e.to_string())?;
    Ok([MAGIC.as_slice(), &salt, &nonce, &ct].concat())
}

fn decrypt(data: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if data.len() < 36 || &data[..8] != MAGIC {
        return Err("This is not a Fluidity backup file.".into());
    }
    let (salt, rest) = data[8..].split_at(16);
    let (nonce, ct) = rest.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(&key_for(password, salt)).map_err(|e| e.to_string())?;
    cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| "Wrong password, or the backup file is damaged.".to_string())
}

/// Packs every connection (config + the files stored with it) and its options.
pub fn export(
    dir: &Path,
    profiles: &Profiles,
    opts: &BTreeMap<String, ProfileOpts>,
    password: &str,
) -> Result<Vec<u8>, String> {
    if password.chars().count() < 8 {
        return Err("Use a password of at least 8 characters.".into());
    }
    let managed = dir.join("profiles");
    let mut out = Vec::new();
    for (name, path) in profiles {
        let cfg = Path::new(path);
        let cfg_name = cfg.file_name().ok_or("bad config path")?.to_string_lossy().to_string();
        let folder = cfg.parent().filter(|p| p.starts_with(&managed));
        let mut files = Vec::new();
        let paths: Vec<_> = match folder {
            Some(f) => fs::read_dir(f).map_err(|e| e.to_string())?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file()).collect(),
            None => vec![cfg.to_path_buf()],
        };
        for p in paths {
            let bytes = fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            files.push(BFile { name: p.file_name().unwrap().to_string_lossy().to_string(), data: B64.encode(bytes) });
        }
        out.push(BProfile { name: name.clone(), config: cfg_name, files });
    }
    let bundle = Bundle { version: 1, profiles: out, opts: opts.clone() };
    encrypt(&serde_json::to_vec(&bundle).map_err(|e| e.to_string())?, password)
}

/// Restores a backup next to what exists: a name that is taken becomes "name (restored)". Returns the new names.
pub fn import(
    dir: &Path,
    bytes: &[u8],
    password: &str,
    profiles: &mut Profiles,
    opts: &mut BTreeMap<String, ProfileOpts>,
) -> Result<Vec<String>, String> {
    let bundle: Bundle = serde_json::from_slice(&decrypt(bytes, password)?).map_err(|e| e.to_string())?;
    let mut added = Vec::new();
    for p in bundle.profiles {
        let mut name = p.name.clone();
        let mut i = 2;
        while profiles.contains_key(&name) {
            name = if i == 2 { format!("{} (restored)", p.name) } else { format!("{} (restored {i})", p.name) };
            i += 1;
        }
        let folder = dir.join("profiles").join(crate::store::safe_dirname(&name));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        for f in &p.files {
            // only a bare file name: nothing in a backup may write outside the connection's folder
            let safe = Path::new(&f.name).file_name().ok_or("bad file name in the backup")?;
            let data = B64.decode(&f.data).map_err(|e| e.to_string())?;
            let target = folder.join(safe);
            fs::write(&target, data).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o600));
            }
        }
        let cfg = Path::new(&p.config).file_name().ok_or("bad config name in the backup")?;
        profiles.insert(name.clone(), folder.join(cfg).to_string_lossy().to_string());
        if let Some(o) = bundle.opts.get(&p.name) {
            let mut o = o.clone();
            o.saved_login = false; // the keychain entries did not come along
            o.saved_key = false;
            opts.insert(name.clone(), o);
        }
        added.push(name);
    }
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("fluidity-bk-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn backup_round_trip_keeps_files_and_options() {
        let src = tmp("src");
        let f = src.join("profiles").join("Berlin");
        fs::create_dir_all(&f).unwrap();
        fs::write(f.join("Berlin.ovpn"), "client\nca ca.crt\n").unwrap();
        fs::write(f.join("ca.crt"), "CERT").unwrap();
        fs::write(f.join("blob.p12"), [0u8, 159, 255, 1]).unwrap();
        let mut profiles = Profiles::new();
        profiles.insert("Berlin".into(), f.join("Berlin.ovpn").to_string_lossy().to_string());
        let mut opts = BTreeMap::new();
        opts.insert("Berlin".into(), ProfileOpts { post_connect: "echo up".into(), saved_login: true, saved_key: true, folder: "Work".into(), ..Default::default() });

        let bytes = export(&src, &profiles, &opts, "correct horse").unwrap();
        assert!(!bytes.windows(6).any(|w| w == b"client"), "the backup must be encrypted");

        // restore into a fresh install, and again next to an existing "Berlin"
        let dst = tmp("dst");
        let (mut p2, mut o2) = (Profiles::new(), BTreeMap::new());
        assert_eq!(import(&dst, &bytes, "correct horse", &mut p2, &mut o2).unwrap(), ["Berlin"]);
        let cfg = &p2["Berlin"];
        assert_eq!(fs::read_to_string(cfg).unwrap(), "client\nca ca.crt\n");
        assert_eq!(fs::read(Path::new(cfg).with_file_name("blob.p12")).unwrap(), [0u8, 159, 255, 1]);
        assert_eq!(o2["Berlin"].post_connect, "echo up");
        assert_eq!(o2["Berlin"].folder, "Work");
        assert!(!o2["Berlin"].saved_login && !o2["Berlin"].saved_key, "keychain entries are not restored");
        assert_eq!(import(&dst, &bytes, "correct horse", &mut p2, &mut o2).unwrap(), ["Berlin (restored)"]);
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn wrong_password_garbage_and_short_passwords_are_refused() {
        let d = tmp("pw");
        let bytes = export(&d, &Profiles::new(), &BTreeMap::new(), "longenough").unwrap();
        let (mut p, mut o) = (Profiles::new(), BTreeMap::new());
        assert!(import(&d, &bytes, "wrong password", &mut p, &mut o).unwrap_err().contains("Wrong password"));
        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(import(&d, &tampered, "longenough", &mut p, &mut o).is_err());
        assert!(import(&d, b"not a backup at all, definitely", "longenough", &mut p, &mut o).unwrap_err().contains("not a Fluidity backup"));
        assert!(export(&d, &Profiles::new(), &BTreeMap::new(), "short").is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_hostile_backup_cannot_write_outside_its_folder() {
        let d = tmp("evil");
        let bundle = Bundle {
            version: 1,
            profiles: vec![BProfile { name: "x".into(), config: "x.ovpn".into(), files: vec![
                BFile { name: "../../escape.txt".into(), data: B64.encode("owned") },
                BFile { name: "x.ovpn".into(), data: B64.encode("client") }] }],
            opts: BTreeMap::new(),
        };
        let bytes = encrypt(&serde_json::to_vec(&bundle).unwrap(), "longenough").unwrap();
        let (mut p, mut o) = (Profiles::new(), BTreeMap::new());
        import(&d, &bytes, "longenough", &mut p, &mut o).unwrap();
        assert!(!d.join("escape.txt").exists() && !d.parent().unwrap().join("escape.txt").exists());
        assert!(d.join("profiles/x/escape.txt").exists(), "the name is reduced to a bare file name");
        let _ = fs::remove_dir_all(&d);
    }
}
