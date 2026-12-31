//! Runs the real binary against a scripted upstream, with a Python agent as the client.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

/// A model API that streams, rate-limits, hangs up and redirects on request.
struct Upstream {
    url: String,
    hits: Arc<AtomicUsize>,
}

fn upstream() -> Upstream {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let h = h.clone();
            std::thread::spawn(move || answer(c, &h));
        }
    });
    Upstream { url, hits }
}

fn answer(mut c: TcpStream, hits: &AtomicUsize) {
    let mut r = BufReader::new(c.try_clone().unwrap());
    let (mut head, mut len) = (String::new(), 0);
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).unwrap_or(0) == 0 {
            return;
        }
        if let Some(n) = l.to_lowercase().strip_prefix("content-length:") {
            len = n.trim().parse().unwrap();
        }
        if l == "\r\n" {
            break;
        }
        head += &l;
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).unwrap();
    let body = String::from_utf8_lossy(&body);
    let n = hits.fetch_add(1, SeqCst);
    // The agent's credential must reach the real API.
    assert!(head.to_lowercase().contains("x-api-key: sk-secret"), "{head}");
    let plain = |c: &mut TcpStream, status: &str, body: &str| {
        let _ = write!(
            c,
            "HTTP/1.1 {status}\r\nset-cookie: session=hush\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
    };
    if body.contains("LIMIT") && n == 0 {
        plain(&mut c, "429 Too Many Requests", "slow down");
    } else if body.contains("REDIRECT") {
        let _ = c.write_all(b"HTTP/1.1 302 Found\r\nlocation: /elsewhere\r\ncontent-length: 0\r\n\r\n");
    } else if body.contains("STREAM") || body.contains("HANGUP") {
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n");
        for i in 0..4 {
            let ev = format!("data: {n}.{i}\n\n");
            let _ = write!(c, "{:x}\r\n{ev}\r\n", ev.len());
            let _ = c.flush();
            std::thread::sleep(Duration::from_millis(60));
            if i == 1 && body.contains("HANGUP") {
                return;
            }
        }
        let _ = c.write_all(b"0\r\n\r\n");
    } else {
        plain(&mut c, "200 OK", &format!("reply {n} to {} bytes", body.len()));
    }
}

/// `ask(text)` posts a message and returns (status, body, seconds to first line).
const AGENT: &str = r#"
import http.client, json, os, subprocess, sys, threading, time
from urllib.parse import urlparse
u = urlparse(os.environ["ANTHROPIC_BASE_URL"])
def ask(text, **extra):
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    t = time.time()
    c.request("POST", u.path + "/v1/messages?key=topsecret",
        json.dumps({"model": "m", "messages": [text], **extra}), {"x-api-key": "sk-secret"})
    r = c.getresponse()
    first = r.fp.peek(1) if r.status == 200 else b""
    dt = time.time() - t
    try: body = r.read().decode()
    except http.client.IncompleteRead as e: body = "CUT " + e.partial.decode()
    return r.status, body, dt
def tool(*argv, **kw):
    p = subprocess.run([os.environ["WT"], "exec", *kw.pop("flags", []), "--", *argv], capture_output=True, text=True, **kw)
    return p.returncode, p.stdout, p.stderr
"#;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("wiretape-e2e-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }

    fn wt(&self, up: &str, args: &[&str], script: Option<&str>) -> Output {
        let bin = env!("CARGO_BIN_EXE_wiretape");
        let mut c = Command::new(bin);
        c.current_dir(&self.0).env("WT", bin).env("ANTHROPIC_BASE_URL", up).args(args);
        if let Some(s) = script {
            c.args(["--", "python3", "-c", &format!("{AGENT}\n{s}")]);
        }
        c.output().unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

/// Nothing listens here, so a replay that touches the network fails.
const NOWHERE: &str = "http://127.0.0.1:1";

#[test]
fn replays_streams_errors_cuts_and_redirects_offline() {
    let (d, up) = (Dir::new("all"), upstream());
    let script = r#"
for t in ["LIMIT", "LIMIT", "plain", "STREAM", "HANGUP", "REDIRECT", "plain"]: print(ask(t)[:2])
sys.exit(7)"#;
    let rec = d.wt(&up.url, &["record", "-o", "a.tape"], Some(script));
    assert_eq!(code(&rec), 7, "{}", err(&rec));
    let text = out(&rec);
    assert!(text.contains("(429, 'slow down')"), "{text}");
    assert!(text.contains("data: 3.3"), "{text}");
    assert!(text.contains("CUT data: 4.0"), "{text}");
    assert!(text.contains("(302, '')"), "{text}");

    let hits = up.hits.load(SeqCst);
    let rep = d.wt(NOWHERE, &["replay", "a.tape", "--strict"], Some(script));
    assert_eq!((code(&rep), out(&rep)), (7, text), "{}", err(&rep));
    assert_eq!(up.hits.load(SeqCst), hits);
}

#[test]
fn secrets_stay_off_the_tape() {
    let (d, up) = (Dir::new("secrets"), upstream());
    assert_eq!(code(&d.wt(&up.url, &["record", "-o", "a.tape"], Some("ask('hi')"))), 0);
    let tape = std::fs::read(d.0.join("a.tape")).unwrap();
    for secret in ["sk-secret", "topsecret", "session=hush"] {
        assert!(!tape.windows(secret.len()).any(|w| w == secret.as_bytes()), "{secret}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d.0.join("a.tape")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn first_token_is_not_held_back() {
    let (d, up) = (Dir::new("stream"), upstream());
    let script = "s, b, dt = ask('STREAM'); print(dt)";
    let first = |o: &Output| out(o).trim().parse::<f64>().unwrap();
    // The whole stream takes 240 ms.
    let rec = d.wt(&up.url, &["record", "-o", "a.tape"], Some(script));
    assert!(first(&rec) < 0.15, "{}", out(&rec));

    let total = "t = time.time(); ask('STREAM'); print(time.time() - t)";
    let fast = d.wt(NOWHERE, &["replay", "a.tape"], Some(total));
    let paced = d.wt(NOWHERE, &["replay", "a.tape", "--timing", "original"], Some(total));
    assert!(first(&fast) < 0.1, "{}", out(&fast));
    assert!(first(&paced) > 0.17, "{}", out(&paced));
}

#[test]
fn divergence_names_the_first_difference() {
    let (d, up) = (Dir::new("diverge"), upstream());
    d.wt(&up.url, &["record", "-o", "a.tape"], Some("ask('one'); ask('two', temperature=0)"));
    let o = d.wt(NOWHERE, &["replay", "a.tape"], Some("ask('one'); print(ask('two', temperature=1))"));
    assert_eq!(code(&o), 3);
    assert!(out(&o).contains("(400,"), "{}", out(&o));
    let e = err(&o);
    assert!(e.contains("event 1") && e.contains("/temperature: recorded 0, got 1"), "{e}");

    let args = ["replay", "a.tape", "--ignore", "/temperature"];
    let o = d.wt(NOWHERE, &args, Some("ask('one'); ask('two', temperature=1)"));
    assert_eq!(code(&o), 0, "{}", err(&o));

    let o = d.wt(NOWHERE, &["replay", "a.tape", "--strict"], Some("ask('one')"));
    assert_eq!(code(&o), 4, "{}", err(&o));
}

#[test]
fn parallel_requests_replay_in_any_order() {
    let (d, up) = (Dir::new("parallel"), upstream());
    let script = |order: &str| {
        format!(
            "out = {{}}\ndef go(i): out[i] = ask(f'q{{i}}')[:2]\n\
             ts = [threading.Thread(target=go, args=(i,)) for i in {order}]\n\
             [t.start() for t in ts]; [t.join() for t in ts]\nprint(sorted(out.items()))"
        )
    };
    let rec = d.wt(&up.url, &["record", "-o", "a.tape"], Some(&script("range(24)")));
    let args = ["replay", "a.tape", "--strict"];
    let rep = d.wt(NOWHERE, &args, Some(&script("reversed(range(24))")));
    assert_eq!((code(&rep), out(&rep)), (0, out(&rec)), "{}", err(&rep));
}

#[test]
fn fork_replays_the_prefix_then_goes_live_onto_a_complete_tape() {
    let (d, up) = (Dir::new("fork"), upstream());
    let script = "for t in 'abcd': print(ask(t)[:2])";
    let rec = out(&d.wt(&up.url, &["record", "-o", "a.tape"], Some(script)));
    let fork = d.wt(&up.url, &["fork", "a.tape", "--at", "2", "-o", "b.tape"], Some(script));
    assert_eq!(code(&fork), 0, "{}", err(&fork));
    assert!(err(&fork).contains("2 replayed, 2 live"), "{}", err(&fork));
    let forked = out(&fork);
    let (rec, forked): (Vec<_>, Vec<_>) = (rec.lines().collect(), forked.lines().collect());
    assert_eq!(rec[..2], forked[..2]);
    assert_ne!(rec[2], forked[2]);

    let rep = d.wt(NOWHERE, &["replay", "b.tape", "--strict"], Some(script));
    assert_eq!(out(&rep).lines().collect::<Vec<_>>(), forked);
    let diff = d.wt(NOWHERE, &["diff", "a.tape", "b.tape"], None);
    assert_eq!(code(&diff), 3);
    assert!(out(&diff).contains("event 2: response"), "{}", out(&diff));
    // Forking must not overwrite an existing tape.
    let again = d.wt(&up.url, &["fork", "a.tape", "--at", "2", "-o", "a.tape"], Some(script));
    assert_eq!(code(&again), 2);
}

#[test]
fn tools_run_once_and_are_played_back() {
    let (d, up) = (Dir::new("tools"), upstream());
    let script = r#"
print(tool("sh", "-c", "echo ran >> side; echo out; echo err >&2; exit 9"))
print(tool("wc", "-c", flags=["--stdin"], input="x" * 300000))
print(tool("true", flags=["--stdin"], input="x" * 300000))"#;
    let rec = d.wt(&up.url, &["record", "-o", "a.tape"], Some(script));
    assert!(out(&rec).contains(r"(9, 'out\n', 'err\n')"), "{}{}", out(&rec), err(&rec));
    assert!(out(&rec).contains("300000"));
    let rep = d.wt(NOWHERE, &["replay", "a.tape", "--strict"], Some(script));
    assert_eq!((code(&rep), out(&rep)), (0, out(&rec)), "{}", err(&rep));
    assert_eq!(std::fs::read_to_string(d.0.join("side")).unwrap(), "ran\n");

    let o = d.wt(NOWHERE, &["replay", "a.tape"], Some("print(tool('rm', '-rf', 'side'))"));
    assert_eq!(code(&o), 3);
    assert!(d.0.join("side").exists(), "a tool that is not on the tape must not run");
}

#[test]
fn a_dead_network_is_recorded_too() {
    let d = Dir::new("dead");
    let rec = d.wt(NOWHERE, &["record", "-o", "a.tape"], Some("print(ask('x')[:2])"));
    assert!(out(&rec).contains("502"), "{}", out(&rec));
    let rep = d.wt(NOWHERE, &["replay", "a.tape"], Some("print(ask('x')[:2])"));
    assert_eq!(out(&rep), out(&rec));
}

#[test]
fn a_killed_agent_leaves_a_readable_tape() {
    let (d, up) = (Dir::new("killed"), upstream());
    let script = "ask('a'); os.kill(os.getppid(), 9); os._exit(0)";
    let rec = d.wt(&up.url, &["record", "-o", "a.tape"], Some(script));
    assert!(rec.status.code().is_none(), "wiretape itself was killed");
    let v = d.wt(NOWHERE, &["verify", "a.tape"], None);
    assert_eq!((code(&v), out(&v).starts_with("ok: 1 events")), (0, true), "{}", out(&v));
}

#[test]
fn show_and_verify() {
    let (d, up) = (Dir::new("show"), upstream());
    d.wt(&up.url, &["record", "-o", "a.tape"], Some("ask('hello'); tool('echo', 'hey')"));
    let list = out(&d.wt(NOWHERE, &["show", "a.tape"], None));
    assert!(list.contains("/anthropic/v1/messages?key=REDACTED m"), "{list}");
    assert!(list.contains("$ echo hey") && list.contains("2 events"), "{list}");
    assert!(out(&d.wt(NOWHERE, &["show", "a.tape", "0"], None)).contains("\"hello\""));
    assert_eq!(code(&d.wt(NOWHERE, &["show", "a.tape", "9"], None)), 2);

    let p = d.0.join("a.tape");
    let mut data = std::fs::read(&p).unwrap();
    data.truncate(data.len() - 3);
    std::fs::write(&p, &data).unwrap();
    assert_eq!(code(&d.wt(NOWHERE, &["verify", "a.tape"], None)), 5);
    data[100] ^= 1;
    std::fs::write(&p, &data).unwrap();
    assert_eq!(code(&d.wt(NOWHERE, &["verify", "a.tape"], None)), 5);
}
