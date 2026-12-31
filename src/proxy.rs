//! The proxy an agent talks to. It records live traffic, answers from a tape, or both.

use crate::http::{read_request, Request, Responder};
use crate::key;
use crate::tape::{pack, unpack, Ending, Event, Exchange, Kind, Tape, ToolCall, Writer};
use crate::Result;
use std::collections::{HashMap, VecDeque};
use std::io::{BufReader, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const TOOL_LOOKUP: &str = "/__wiretape/tool/lookup";
pub const TOOL_RECORD: &str = "/__wiretape/tool/record";

/// Never forwarded: they describe a single connection, or the proxy has to set them itself.
const HOP: [&str; 10] = [
    "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding",
    "upgrade", "host", "content-length", "expect",
];

#[derive(Default)]
pub struct Config {
    /// (name, base URL). `/name/rest` is sent to `base/rest`.
    pub upstreams: Vec<(String, String)>,
    /// JSON pointers left out when comparing requests. `*` matches any key or index.
    pub ignore: Vec<String>,
    /// Answer from this tape first.
    pub source: Option<Tape>,
    /// Use only the first N events of `source`.
    pub limit: Option<u64>,
    /// On a miss, go upstream instead of failing.
    pub live: bool,
    pub out: Option<Writer>,
    /// Replay chunks at the pace they were recorded instead of immediately.
    pub original_timing: bool,
}

#[derive(Default, Debug, Clone)]
pub struct Report {
    pub replayed: u64,
    pub live: u64,
    /// Requests that matched nothing on the tape, in order.
    pub divergences: Vec<String>,
    /// Recorded events nobody asked for.
    pub unused: usize,
    /// Exchanges still running when the agent exited. They are not on the tape.
    pub in_flight: usize,
    pub write_error: Option<String>,
}

#[derive(Default)]
struct Slots {
    events: Vec<Arc<Event>>,
    used: Vec<bool>,
    /// Agents run requests in parallel, so replay matches on content, not on arrival order.
    /// Identical requests (retries, sampling) are answered in the order they were recorded.
    by_key: HashMap<[u8; 32], VecDeque<usize>>,
}

struct Shared {
    cfg: Config,
    out: Option<Mutex<Writer>>,
    slots: Mutex<Slots>,
    report: Mutex<Report>,
    active: Mutex<usize>,
    idle: Condvar,
    seq: AtomicU64,
    epoch: Instant,
    agent: ureq::Agent,
}

pub struct Proxy {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
}

fn key_of(kind: &Kind, ignore: &[String]) -> [u8; 32] {
    match kind {
        Kind::Http(x) => http_key(&x.method, &x.path, &x.request, ignore),
        Kind::Tool(t) => tool_key(&t.argv, &t.stdin),
    }
}

fn http_key(method: &str, path: &str, body: &[u8], ignore: &[String]) -> [u8; 32] {
    let body = key::canonical(body, ignore);
    key::hash(&[b"http", method.as_bytes(), path.as_bytes(), &body])
}

fn tool_key(argv: &[String], stdin: &[u8]) -> [u8; 32] {
    let argv: Vec<&[u8]> = argv.iter().map(|a| a.as_bytes()).collect();
    key::hash(&[b"tool", &pack(&argv), stdin])
}

impl Proxy {
    pub fn start(mut cfg: Config) -> Result<Self> {
        for (name, url) in &cfg.upstreams {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(format!("upstream {name}: {url:?} is not an http(s) URL").into());
            }
        }
        let mut slots = Slots::default();
        if let Some(tape) = cfg.source.take() {
            let limit = cfg.limit.unwrap_or(u64::MAX);
            for ev in tape.events.into_iter().filter(|e| e.seq < limit) {
                let k = key_of(&ev.kind, &cfg.ignore);
                slots.by_key.entry(k).or_default().push_back(slots.events.len());
                slots.events.push(Arc::new(ev));
                slots.used.push(false);
            }
        }
        // Errors, redirects and slow responses belong to the agent: pass them on untouched.
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .allow_non_standard_methods(true)
            .build()
            .new_agent();
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            out: cfg.out.take().map(Mutex::new),
            cfg,
            slots: Mutex::new(slots),
            report: Mutex::default(),
            active: Mutex::new(0),
            idle: Condvar::new(),
            seq: AtomicU64::new(0),
            epoch: Instant::now(),
            agent,
        });
        let s = shared.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let s = s.clone();
                std::thread::spawn(move || {
                    // An error here means the client hung up or sent something malformed.
                    // Either way the connection is done; the exchange itself is recorded.
                    let _ = s.serve(conn);
                });
            }
        });
        Ok(Self { addr, shared })
    }

    /// Waits up to `grace` for running exchanges to reach the tape, then reports.
    pub fn finish(&self, grace: Duration) -> Report {
        let active = self.shared.active.lock().unwrap();
        let (active, _) =
            self.shared.idle.wait_timeout_while(active, grace, |n| *n > 0).unwrap();
        let mut r = self.shared.report.lock().unwrap().clone();
        r.in_flight = *active;
        r.unused = self.shared.slots.lock().unwrap().used.iter().filter(|u| !**u).count();
        r
    }
}

struct Active<'a>(&'a Shared);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        *self.0.active.lock().unwrap() -= 1;
        self.0.idle.notify_all();
    }
}

impl Shared {
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_micros() as u64
    }

    fn serve(&self, conn: TcpStream) -> Result<()> {
        conn.set_nodelay(true)?;
        let mut w = conn.try_clone()?;
        let mut r = BufReader::new(conn);
        while let Some(req) = read_request(&mut r, &mut w)? {
            *self.active.lock().unwrap() += 1;
            let _active = Active(self);
            let reusable = match req.path.as_str() {
                TOOL_LOOKUP => self.tool_lookup(&req, &mut w)?,
                TOOL_RECORD => self.tool_record(&req, &mut w)?,
                _ => self.exchange(&req, &mut w)?,
            };
            if !reusable || !req.keep_alive {
                break;
            }
        }
        Ok(())
    }

    fn take(&self, key: &[u8; 32]) -> Option<Arc<Event>> {
        let mut s = self.slots.lock().unwrap();
        let i = s.by_key.get_mut(key)?.pop_front()?;
        s.used[i] = true;
        Some(s.events[i].clone())
    }

    fn append(&self, seq: u64, start_us: u64, kind: Kind) {
        let Some(out) = &self.out else { return };
        let ev = Event { seq, start_us, end_us: self.now(), kind };
        if let Err(e) = out.lock().unwrap().append(&ev) {
            self.report.lock().unwrap().write_error.get_or_insert(e.to_string());
        }
    }

    /// Returns whether the connection can carry another request.
    fn exchange(&self, req: &Request, w: &mut TcpStream) -> Result<bool> {
        let start = self.now();
        let seq = self.seq.fetch_add(1, Relaxed);
        let path = key::redact_path(&req.path);
        let hit = match self.cfg.live && self.slots.lock().unwrap().events.is_empty() {
            true => None, // plain recording: skip the hashing
            false => self.take(&http_key(&req.method, &path, &req.body, &self.cfg.ignore)),
        };
        if let Some(ev) = hit {
            self.report.lock().unwrap().replayed += 1;
            let Kind::Http(x) = &ev.kind else { unreachable!("keys are tagged by kind") };
            let sent = self.play(req, x, start, w);
            self.append(seq, start, ev.kind.clone());
            return Ok(sent? && x.ending != Ending::Truncated);
        }
        if !self.cfg.live {
            let msg = self.diverged(seq, |k| match k {
                Kind::Http(x) if x.method == req.method && x.path == path => {
                    Some((&x.request, key::diff_bodies(&x.request, &req.body, &self.cfg.ignore)))
                }
                _ => None,
            }, &format!("{} {path}", req.method), &req.body);
            return refuse(req, w, 400, &msg);
        }
        self.report.lock().unwrap().live += 1;
        self.forward(req, path, seq, start, w)
    }

    fn play(&self, req: &Request, x: &Exchange, start: u64, w: &mut TcpStream) -> Result<bool> {
        let pace = |t: u64| {
            if self.cfg.original_timing {
                let due = start + t;
                std::thread::sleep(Duration::from_micros(due.saturating_sub(self.now())));
            }
        };
        pace(x.chunks.first().map_or(0, |c| c.0));
        let mut out = Responder::start(w, req, x.status, &x.headers)?;
        let mut rest = &x.response[..];
        for (t, len) in &x.chunks {
            pace(*t);
            let (chunk, tail) = rest.split_at(*len as usize);
            out.send(chunk)?;
            rest = tail;
        }
        if x.ending != Ending::Truncated {
            out.finish()?;
        }
        Ok(true)
    }

    fn forward(
        &self,
        req: &Request,
        path: String,
        seq: u64,
        start: u64,
        w: &mut TcpStream,
    ) -> Result<bool> {
        let Some(url) = self.upstream_url(&req.path) else {
            let names: Vec<&str> = self.cfg.upstreams.iter().map(|u| u.0.as_str()).collect();
            let msg = format!("no upstream for {path}; known prefixes: {}", names.join(", "));
            return refuse(req, w, 404, &msg);
        };
        let mut x = Exchange {
            method: req.method.clone(),
            path,
            request: req.body.clone(),
            status: 502,
            headers: vec![("content-type".into(), "application/json".into())],
            chunks: vec![],
            response: vec![],
            ending: Ending::Unreachable,
        };
        let resp = match self.send_upstream(req, &url) {
            Ok(r) => r,
            Err(e) => {
                x.response = error_body(&format!("upstream unreachable: {e}"));
                x.chunks = vec![(self.now() - start, x.response.len() as u32)];
                let sent = self.play(req, &x, start, w);
                self.append(seq, start, Kind::Http(x));
                return sent;
            }
        };
        x.status = resp.status().as_u16();
        // Lossy, because header values may be Latin-1 while the tape stores UTF-8.
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter(|(k, _)| !HOP.contains(&k.as_str()))
            .map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();
        x.headers = headers.iter().filter(|h| h.0 != "set-cookie").cloned().collect();
        x.ending = Ending::Truncated;

        let mut body = resp.into_body().into_reader();
        let mut buf = vec![0u8; 64 * 1024];
        // Forward first, record after: the tape never sits between a token and the agent.
        let mut run = || -> std::io::Result<()> {
            let mut out = Responder::start(w, req, x.status, &headers)?;
            loop {
                let n = body.read(&mut buf)?;
                if n == 0 {
                    x.ending = Ending::Complete;
                    return out.finish();
                }
                let at = self.now() - start;
                let sent = out.send(&buf[..n]);
                x.chunks.push((at, n as u32));
                x.response.extend_from_slice(&buf[..n]);
                sent?;
            }
        };
        let ok = run().is_ok();
        self.append(seq, start, Kind::Http(x));
        Ok(ok)
    }

    fn upstream_url(&self, path: &str) -> Option<String> {
        let (name, rest) = path[1..].split_once('/')?;
        let base = &self.cfg.upstreams.iter().find(|u| u.0 == name)?.1;
        Some(format!("{}/{rest}", base.trim_end_matches('/')))
    }

    fn send_upstream(
        &self,
        req: &Request,
        url: &str,
    ) -> std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        let mut b = ureq::http::Request::builder().method(req.method.as_str()).uri(url);
        for (k, v) in &req.headers {
            if !HOP.contains(&k.as_str()) && k != "accept-encoding" {
                b = b.header(k, v);
            }
        }
        // Ask for plain bytes, so tapes can be read and diffed.
        b = b.header("accept-encoding", "identity");
        if req.body.is_empty() && !matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
            self.agent.run(b.body(())?)
        } else {
            self.agent.run(b.body(&req.body[..])?)
        }
    }

    /// Records a divergence and describes the closest unused recording.
    fn diverged<'e>(
        &self,
        seq: u64,
        candidate: impl Fn(&Kind) -> Option<(&Vec<u8>, Vec<String>)> + 'e,
        what: &str,
        got: &[u8],
    ) -> String {
        let s = self.slots.lock().unwrap();
        let ig = &self.cfg.ignore;
        let got = key::canonical(got, ig);
        let mut best: Option<(usize, u64, Vec<String>)> = None;
        for (ev, _) in s.events.iter().zip(&s.used).filter(|(_, used)| !**used) {
            let Some((body, diff)) = candidate(&ev.kind) else { continue };
            let same = key::canonical(body, ig).iter().zip(&got).take_while(|(a, b)| a == b).count();
            if best.as_ref().is_none_or(|b| same > b.0) {
                best = Some((same, ev.seq, diff));
            }
        }
        let msg = match best {
            Some((_, n, diff)) => {
                format!("event {seq} ({what}) differs from recorded event {n}\n  {}", diff.join("\n  "))
            }
            None => format!("event {seq} ({what}) has no unused recording to match"),
        };
        self.report.lock().unwrap().divergences.push(msg.clone());
        msg
    }

    fn tool_lookup(&self, req: &Request, w: &mut TcpStream) -> Result<bool> {
        let start = self.now();
        let [argv, stdin] = unpack::<2>(&req.body)?;
        let argv: Vec<String> = serde_json::from_slice(argv)?;
        let seq = self.seq.fetch_add(1, Relaxed);
        if let Some(ev) = self.take(&tool_key(&argv, stdin)) {
            self.report.lock().unwrap().replayed += 1;
            let Kind::Tool(t) = &ev.kind else { unreachable!("keys are tagged by kind") };
            self.append(seq, start, ev.kind.clone());
            let body = pack(&[t.code.to_string().as_bytes(), &t.stdout, &t.stderr]);
            return reply(req, w, 200, &body);
        }
        if self.cfg.live {
            self.report.lock().unwrap().live += 1;
            return reply(req, w, 404, &pack(&[&seq.to_le_bytes(), &start.to_le_bytes()]));
        }
        let shown = argv.join(" ");
        let msg = self.diverged(seq, |k| match k {
            Kind::Tool(t) => {
                let mut d = vec![];
                if t.argv != argv {
                    d.push(format!("recorded `{}`, got `{shown}`", t.argv.join(" ")));
                } else {
                    d.push("same command, different stdin".into());
                }
                Some((&t.stdin, d))
            }
            _ => None,
        }, &format!("tool `{shown}`"), stdin);
        reply(req, w, 409, msg.as_bytes())
    }

    fn tool_record(&self, req: &Request, w: &mut TcpStream) -> Result<bool> {
        let [seq, start, argv, code, stdin, stdout, stderr] = unpack::<7>(&req.body)?;
        let call = ToolCall {
            argv: serde_json::from_slice(argv)?,
            code: std::str::from_utf8(code)?.parse()?,
            stdin: stdin.into(),
            stdout: stdout.into(),
            stderr: stderr.into(),
        };
        let (seq, start) = (u64::from_le_bytes(seq.try_into()?), u64::from_le_bytes(start.try_into()?));
        self.append(seq, start, Kind::Tool(call));
        reply(req, w, 200, b"")
    }
}

fn error_body(msg: &str) -> Vec<u8> {
    let v = serde_json::json!({"type":"error","error":{"type":"wiretape","message":msg}});
    v.to_string().into_bytes()
}

/// `x-should-retry: false` stops the OpenAI and Anthropic SDKs from retrying a request that
/// will never match.
fn refuse(req: &Request, w: &mut TcpStream, status: u16, msg: &str) -> Result<bool> {
    let headers = [
        ("content-type".to_string(), "application/json".to_string()),
        ("x-should-retry".to_string(), "false".to_string()),
    ];
    let mut out = Responder::start(w, req, status, &headers)?;
    out.send(&error_body(msg))?;
    out.finish()?;
    Ok(true)
}

fn reply(req: &Request, w: &mut TcpStream, status: u16, body: &[u8]) -> Result<bool> {
    let mut out = Responder::start(w, req, status, &[])?;
    out.send(body)?;
    out.finish()?;
    Ok(true)
}
