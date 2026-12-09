//! Saved logins live in the system keychain (Secret Service on Linux, Keychain on macOS,
//! Credential Manager on Windows), never in Fluidity's own files.
use keyring::Entry;

const SERVICE: &str = "Fluidity";

fn entry(name: &str) -> Result<Entry, String> {
    Entry::new(SERVICE, name).map_err(|e| e.to_string())
}

pub fn save(name: &str, user: &str, pass: &str) -> Result<(), String> {
    let json = serde_json::json!({ "u": user, "p": pass }).to_string();
    entry(name)?.set_password(&json).map_err(|e| format!("could not save to the keychain: {e}"))
}

pub fn load(name: &str) -> Option<(String, String)> {
    let json: serde_json::Value = serde_json::from_str(&entry(name).ok()?.get_password().ok()?).ok()?;
    Some((json["u"].as_str()?.to_string(), json["p"].as_str()?.to_string()))
}

pub fn forget(name: &str) {
    if let Ok(e) = entry(name) {
        let _ = e.delete_credential();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_the_keychain_when_one_is_available() {
        let name = format!("fluidity-test-{}", std::process::id());
        if let Err(e) = save(&name, "alice", "s3cret") {
            eprintln!("skipped: no keychain here ({e})");
            return;
        }
        assert_eq!(load(&name), Some(("alice".into(), "s3cret".into())));
        forget(&name);
        assert_eq!(load(&name), None);
    }
}
