//! One administrator password per session (Linux).
//!
//! The first thing that needs root starts ONE `pkexec sh` (the password is asked once); every later command is sent to
//! it over a pipe that only this process holds, so nothing else of the user can talk to it (a FIFO or socket in the
//! home folder could be). The helper ends when the app ends (the pipe closes, so it never outlives the app) or when the person denies the dialog,
//! and the next command then asks again. Commands travel base64-encoded, one per line, so no content can break the
//! line protocol; the output comes back tagged with the command's id.
//!
//! macOS and Windows still ask each time (osascript / UAC give no pipe to a long-lived elevated shell).

use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    os::unix::process::ExitStatusExt,
    process::{Child, ChildStdin, Command, Output, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
};

/// The shell that runs as root. For every request line `id<TAB>mode<TAB>base64(command)` it runs the command
/// (`bg` in the background), sending every output line as `O<TAB>id<TAB>text` and the end as `X<TAB>id<TAB>exit code`.
const SCRIPT: &str = r#"
T=$(printf '\t')
D=$(mktemp -d) || exit 1
trap 'rm -rf "$D"' EXIT
while IFS= read -r line; do
  id=${line%%"$T"*}; rest=${line#*"$T"}; mode=${rest%%"$T"*}; b=${rest#*"$T"}
  run() {
    c=$(printf %s "$b" | base64 -d)
    { ( eval "$c" ) </dev/null 2>&1; echo $? >"$D/$id"; } | while IFS= read -r l || [ -n "$l" ]; do printf 'O\t%s\t%s\n' "$id" "$l"; done
    printf 'X\t%s\t%s\n' "$id" "$(cat "$D/$id" 2>/dev/null || echo 1)"; rm -f "$D/$id"
  }
  if [ "$mode" = bg ]; then run & else run; fi
done
"#;

const RUNNING: i32 = i32::MIN;

/// `'it'\''s'`: one shell word.
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A shell command line for `bin args…`.
pub fn command(bin: &str, args: &[String]) -> String {
    std::iter::once(bin).chain(args.iter().map(String::as_str)).map(quote).collect::<Vec<_>>().join(" ")
}

type OnLine = Box<dyn Fn(&str) + Send>;
type OnDone = Box<dyn FnOnce(i32) + Send>;

struct Pending {
    on_line: OnLine,
    done: OnDone,
}

struct Helper {
    stdin: ChildStdin,
    child: Child,
    alive: Arc<AtomicBool>,
    pending: Arc<Mutex<HashMap<u64, Pending>>>,
}

static HELPER: Mutex<Option<Helper>> = Mutex::new(None);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A command running (in the background) as root.
pub struct Job {
    code: AtomicI32,
}

impl Job {
    /// Some(exit code) once it has ended.
    pub fn exit_code(&self) -> Option<i32> {
        match self.code.load(Ordering::SeqCst) {
            RUNNING => None,
            c => Some(c),
        }
    }
}

fn start() -> Result<Helper, String> {
    let mut child = Command::new("pkexec")
        .args(["/bin/sh", "-c", SCRIPT])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not start pkexec: {e}"))?;
    let stdin = child.stdin.take().ok_or("no stdin")?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let mut stderr = child.stderr.take().ok_or("no stderr")?;
    let alive = Arc::new(AtomicBool::new(true));
    let pending: Arc<Mutex<HashMap<u64, Pending>>> = Arc::default();
    let errtext = Arc::new(Mutex::new(String::new()));

    let et = errtext.clone();
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        *et.lock().unwrap() = s;
    });

    let (alive2, pending2) = (alive.clone(), pending.clone());
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let mut p = line.splitn(3, '\t');
            let (kind, id, text) = (p.next(), p.next().and_then(|i| i.parse::<u64>().ok()), p.next().unwrap_or(""));
            match (kind, id) {
                (Some("O"), Some(id)) => {
                    if let Some(pd) = pending2.lock().unwrap().get(&id) {
                        (pd.on_line)(text);
                    }
                }
                (Some("X"), Some(id)) => {
                    let pd = pending2.lock().unwrap().remove(&id);
                    if let Some(pd) = pd {
                        (pd.done)(text.trim().parse().unwrap_or(1));
                    }
                }
                _ => {}
            }
        }
        // the helper ended (denied dialog, killed, app closing): everything still waiting fails
        alive2.store(false, Ordering::SeqCst);
        let _ = err_thread.join();
        let why = errtext.lock().unwrap().trim().to_string();
        let why = if why.is_empty() { "the administrator helper stopped (permission was not given?)".to_string() } else { why };
        let all: Vec<Pending> = pending2.lock().unwrap().drain().map(|(_, v)| v).collect();
        for pd in all {
            (pd.on_line)(&why);
            (pd.done)(-1);
        }
    });
    Ok(Helper { stdin, child, alive, pending })
}

fn submit(cmd: &str, bg: bool, on_line: OnLine, done: OnDone) -> Result<(), String> {
    let mut guard = HELPER.lock().unwrap();
    if guard.as_mut().is_some_and(|h| !h.alive.load(Ordering::SeqCst) || h.child.try_wait().ok().flatten().is_some()) {
        *guard = None;
    }
    if guard.is_none() {
        *guard = Some(start()?);
    }
    let h = guard.as_mut().unwrap();
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    h.pending.lock().unwrap().insert(id, Pending { on_line, done });
    let line = format!("{id}\t{}\t{}\n", if bg { "bg" } else { "fg" }, STANDARD.encode(cmd));
    if let Err(e) = h.stdin.write_all(line.as_bytes()).and_then(|_| h.stdin.flush()) {
        h.pending.lock().unwrap().remove(&id);
        *guard = None;
        return Err(format!("the administrator helper is gone: {e}"));
    }
    Ok(())
}

/// Runs a command as root and waits. stdout and stderr come back merged in `stdout`.
pub fn output(cmd: &str) -> Result<Output, String> {
    let buf = Arc::new(Mutex::new(String::new()));
    let (tx, rx) = mpsc::channel::<i32>();
    let b = buf.clone();
    submit(
        cmd,
        false,
        Box::new(move |l| {
            let mut s = b.lock().unwrap();
            s.push_str(l);
            s.push('\n');
        }),
        Box::new(move |c| {
            let _ = tx.send(c);
        }),
    )?;
    let code = rx.recv().map_err(|_| "the administrator helper stopped".to_string())?;
    let stdout = buf.lock().unwrap().clone().into_bytes();
    Ok(Output { status: std::process::ExitStatus::from_raw(if code < 0 { 255 << 8 } else { (code & 0xff) << 8 }), stdout, stderr: Vec::new() })
}

/// Starts a command as root in the background; every output line goes to `on_line`.
pub fn spawn(cmd: &str, on_line: OnLine) -> Result<Arc<Job>, String> {
    let job = Arc::new(Job { code: AtomicI32::new(RUNNING) });
    let j = job.clone();
    submit(cmd, true, on_line, Box::new(move |c| j.code.store(c, Ordering::SeqCst)))?;
    Ok(job)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_words_safely() {
        assert_eq!(quote("it's"), "'it'\\''s'");
        assert_eq!(command("a b", &["c'd".into(), "$(x)".into()]), "'a b' 'c'\\''d' '$(x)'");
    }

    /// The protocol script itself, run as the current user (no pkexec): output is tagged and the exit code is reported.
    #[test]
    fn script_runs_commands_and_reports_codes() {
        let mut ch = Command::new("/bin/sh")
            .args(["-c", SCRIPT])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut si = ch.stdin.take().unwrap();
        let req = |id: u32, mode: &str, c: &str| format!("{id}\t{mode}\t{}\n", STANDARD.encode(c));
        si.write_all(req(1, "fg", "echo hello; echo 'two words' >&2; exit 3").as_bytes()).unwrap();
        // a multi-line command and stdin that must not eat the next request
        si.write_all(req(2, "fg", "cat; printf 'a\\nb\\n'").as_bytes()).unwrap();
        si.write_all(req(3, "fg", "printf 'no newline at the end'").as_bytes()).unwrap();
        drop(si);
        let mut out = String::new();
        ch.stdout.take().unwrap().read_to_string(&mut out).unwrap();
        ch.wait().unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines.contains(&"O\t1\thello"), "{out}");
        assert!(lines.contains(&"O\t1\ttwo words"), "{out}");
        assert!(lines.contains(&"X\t1\t3"), "{out}");
        assert!(lines.contains(&"O\t2\ta") && lines.contains(&"O\t2\tb") && lines.contains(&"X\t2\t0"), "{out}");
        assert!(lines.contains(&"O\t3\tno newline at the end") && lines.contains(&"X\t3\t0"), "{out}");
    }

    /// The whole path with a stand-in `pkexec` (runs the command as the current user and counts how often it is
    /// started): several commands, a background job and an end of the helper must cost exactly one "password prompt".
    #[test]
    fn one_pkexec_for_many_commands() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("fluidity-helper-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let count = dir.join("count");
        let stub = dir.join("pkexec");
        std::fs::write(&stub, format!("#!/bin/sh\necho x >> '{}'\nexec \"$@\"\n", count.display())).unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let old = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{old}", dir.display()));

        let o = output(&command("echo", &["one".into()])).unwrap();
        assert!(o.status.success() && String::from_utf8_lossy(&o.stdout) == "one\n");
        let o = output("echo two; exit 7").unwrap();
        assert_eq!(o.status.code(), Some(7));
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let l2 = lines.clone();
        let job = spawn("echo bg-line; sleep 0.3; echo bg-end", Box::new(move |l| l2.lock().unwrap().push(l.to_string()))).unwrap();
        assert!(job.exit_code().is_none());
        let o = output("echo three").unwrap(); // does not wait for the background job
        assert!(o.status.success());
        for _ in 0..50 {
            if job.exit_code().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(job.exit_code(), Some(0));
        assert_eq!(*lines.lock().unwrap(), vec!["bg-line", "bg-end"]);
        let started = std::fs::read_to_string(&count).unwrap().lines().count();
        std::env::set_var("PATH", old);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(started, 1, "pkexec must be started once for the whole session");
    }
}
