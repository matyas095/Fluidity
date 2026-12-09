//! Per-connection options (scripts and kill switch) and the script runner.
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, Read},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(default)]
pub struct ProfileOpts {
    pub pre_connect: String,
    pub post_connect: String,
    pub pre_disconnect: String,
    pub post_disconnect: String,
    pub kill_switch: bool,
    /// group in the connection list ("" = none)
    pub folder: String,
    /// "only send these networks through the VPN" ("" = everything)
    pub split_routes: String,
    /// a login for this connection is stored in the system keychain
    pub saved_login: bool,
    /// the private-key passphrase is stored in the system keychain
    pub saved_key: bool,
}

fn forward<R: Read + Send + 'static>(r: R, tx: mpsc::Sender<String>) {
    thread::spawn(move || {
        for line in BufReader::new(r).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
}

/// Runs a shell command (`sh -c` / `cmd /C`) as the current user. Output goes to `log`.
/// Gives up after 60 seconds.
pub fn run_script(script: &str, env: &[(&str, String)], mut log: impl FnMut(&str)) -> Result<(), String> {
    if script.trim().is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", script]).creation_flags(0x0800_0000);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    };
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("could not start the script: {e}"))?;
    let (tx, rx) = mpsc::channel();
    if let Some(o) = child.stdout.take() {
        forward(o, tx.clone());
    }
    if let Some(e) = child.stderr.take() {
        forward(e, tx.clone());
    }
    drop(tx);

    let start = Instant::now();
    let status = loop {
        while let Ok(l) = rx.try_recv() {
            log(&l);
        }
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if start.elapsed() > Duration::from_secs(60) {
                    let _ = child.kill();
                    return Err("the script did not finish within 60 seconds".into());
                }
                thread::sleep(Duration::from_millis(40));
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    thread::sleep(Duration::from_millis(80));
    while let Ok(l) = rx.try_recv() {
        log(&l);
    }
    if status.success() {
        Ok(())
    } else {
        Err(format!("the script exited with {status}"))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn runs_scripts_with_env_and_captures_output() {
        let mut lines = Vec::new();
        run_script("echo hello $FLUIDITY_NAME; echo oops >&2", &[("FLUIDITY_NAME", "demo".into())], |l| {
            lines.push(l.to_string())
        })
        .unwrap();
        lines.sort();
        assert_eq!(lines, ["hello demo", "oops"]);
    }

    #[test]
    fn reports_failures_and_skips_empty_scripts() {
        assert!(run_script("exit 3", &[], |_| {}).unwrap_err().contains("exited"));
        assert!(run_script("   ", &[], |_| {}).is_ok());
    }
}
