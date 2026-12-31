use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;
use wiretape::key;
use wiretape::proxy::{Config, Proxy, Report, TOOL_LOOKUP, TOOL_RECORD};
use wiretape::tape::{pack, unpack, Ending, Event, Kind, Tape, Writer};
use wiretape::Result;

const USAGE: &str = "\
wiretape: record an agent run on the wire, replay it offline, fork it at any step

  wiretape record -o RUN.tape [--upstream NAME=URL]... -- CMD...
  wiretape replay RUN.tape [--ignore PTR]... [--timing original] [--strict] -- CMD...
  wiretape fork   RUN.tape --at N -o NEW.tape [--ignore PTR]... [--upstream NAME=URL]... -- CMD...
  wiretape exec   [--stdin] -- CMD...      run a tool through the tape (inside the commands above)
  wiretape show   RUN.tape [N]             list events, or print event N in full
  wiretape diff   A.tape B.tape [--ignore PTR]...
  wiretape verify RUN.tape

CMD runs with ANTHROPIC_BASE_URL and OPENAI_BASE_URL pointing at the proxy. If they are already
set, their old values become the upstreams. Any other NAME sets NAME_BASE_URL.

Exit codes: the command's own, or
  3  replay diverged, or diff found a difference
  4  --strict, and some recorded events were never asked for
  5  the tape is incomplete or damaged
  2  usage or setup error";

const DIVERGED: u8 = 3;
const UNUSED: u8 = 4;
const BAD_TAPE: u8 = 5;

#[derive(Default)]
struct Args {
    files: Vec<String>,
    out: Option<String>,
    at: Option<u64>,
    ignore: Vec<String>,
    upstream: Vec<(String, String)>,
    original_timing: bool,
    strict: bool,
    stdin: bool,
    cmd: Vec<String>,
}

fn parse(args: Vec<String>) -> Result<Args> {
    let mut a = Args::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--" => {
                a.cmd = it.collect();
                break;
            }
            "-o" | "--out" => a.out = Some(value()?),
            "--at" => a.at = Some(value()?.parse().map_err(|_| "--at needs an event number")?),
            "--ignore" => {
                let p = value()?;
                if !p.starts_with('/') {
                    return Err(format!("--ignore {p:?}: JSON pointers start with /").into());
                }
                a.ignore.push(p)
            }
            "--upstream" => {
                let v = value()?;
                let (n, u) = v.split_once('=').ok_or("--upstream takes NAME=URL")?;
                if n.is_empty() || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    return Err(format!("upstream name {n:?}: use letters, digits and _").into());
                }
                a.upstream.push((n.into(), u.into()))
            }
            "--timing" => {
                a.original_timing = match value()?.as_str() {
                    "original" => true,
                    "instant" => false,
                    v => return Err(format!("--timing {v}: use original or instant").into()),
                }
            }
            "--strict" => a.strict = true,
            "--stdin" => a.stdin = true,
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg}").into()),
            _ => a.files.push(arg),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || ["help", "-h", "--help"].contains(&args[0].as_str()) {
        println!("{USAGE}");
        return ExitCode::from(if args.is_empty() { 2 } else { 0 });
    }
    let verb = args.remove(0);
    match parse(args).and_then(|a| run(&verb, a)) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("wiretape: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(verb: &str, a: Args) -> Result<u8> {
    let files = |n: std::ops::RangeInclusive<usize>| match n.contains(&a.files.len()) {
        true => Ok(()),
        false => Err(format!("wrong number of files for {verb}; see wiretape help")),
    };
    match verb {
        "record" => {
            files(0..=0)?;
            let out = Writer::create(Path::new(a.out.as_ref().ok_or("record needs -o FILE")?))?;
            agent(a, None, true, Some(out))
        }
        "replay" => {
            files(1..=1)?;
            let tape = open(&a.files[0])?;
            agent(a, Some(tape), false, None)
        }
        "fork" => {
            files(1..=1)?;
            a.at.ok_or("fork needs --at N")?;
            let tape = open(&a.files[0])?;
            let out = Writer::create(Path::new(a.out.as_ref().ok_or("fork needs -o FILE")?))?;
            agent(a, Some(tape), true, Some(out))
        }
        "exec" => exec(a),
        "show" => {
            files(1..=2)?;
            show(&open(&a.files[0])?, a.files.get(1))
        }
        "diff" => {
            files(2..=2)?;
            Ok(diff(&open(&a.files[0])?, &open(&a.files[1])?, &a.ignore))
        }
        "verify" => {
            files(1..=1)?;
            match Tape::open(Path::new(&a.files[0])) {
                Ok(t) if t.torn == 0 => {
                    println!("ok: {} events, {} bytes", t.events.len(), t.bytes);
                    Ok(0)
                }
                Ok(t) => {
                    println!("{} intact events, then {} unreadable bytes", t.events.len(), t.torn);
                    Ok(BAD_TAPE)
                }
                Err(e) => {
                    println!("{e}");
                    Ok(BAD_TAPE)
                }
            }
        }
        _ => Err(format!("unknown command {verb}; see wiretape help").into()),
    }
}

fn open(path: &str) -> Result<Tape> {
    let t = Tape::open(Path::new(path))?;
    if t.torn > 0 {
        eprintln!(
            "wiretape: {path} ends in {} unreadable bytes; using the {} events before them",
            t.torn,
            t.events.len()
        );
    }
    Ok(t)
}

/// The upstreams given as flags, plus the two built-in ones unless a flag replaced them.
fn upstreams(given: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut all = given;
    for (name, default) in
        [("anthropic", "https://api.anthropic.com"), ("openai", "https://api.openai.com/v1")]
    {
        if !all.iter().any(|u| u.0 == name) {
            let set = std::env::var(env_name(name)).ok().filter(|v| !v.is_empty());
            all.push((name.into(), set.unwrap_or_else(|| default.into())));
        }
    }
    all
}

fn env_name(upstream: &str) -> String {
    format!("{}_BASE_URL", upstream.to_ascii_uppercase())
}

fn agent(a: Args, source: Option<Tape>, live: bool, out: Option<Writer>) -> Result<u8> {
    let (program, rest) = a.cmd.split_first().ok_or("nothing to run; put the command after --")?;
    let ups = upstreams(a.upstream);
    // A tape knows which prefixes its agent used, so replay needs no --upstream flags.
    let mut names: Vec<String> = ups.iter().map(|u| u.0.clone()).collect();
    for ev in source.iter().flat_map(|t| &t.events) {
        if let Kind::Http(x) = &ev.kind {
            let n = x.path[1..].split('/').next().unwrap_or("");
            if !names.iter().any(|m| m == n) {
                names.push(n.into());
            }
        }
    }
    let proxy = Proxy::start(Config {
        upstreams: ups,
        ignore: a.ignore,
        source,
        limit: a.at,
        live,
        out,
        original_timing: a.original_timing,
    })?;
    let base = format!("http://{}", proxy.addr);
    let mut cmd = Command::new(program);
    cmd.args(rest).env("WIRETAPE_PROXY", proxy.addr.to_string());
    for n in &names {
        cmd.env(env_name(n), format!("{base}/{n}"));
    }
    if !live {
        // SDKs refuse to start without a key. Replay never sends one anywhere.
        for k in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"] {
            if std::env::var_os(k).is_none() {
                cmd.env(k, "wiretape-replay");
            }
        }
    }
    let status = cmd.status().map_err(|e| format!("cannot run {program}: {e}"))?;
    let r = proxy.finish(Duration::from_secs(2));
    summarize(&r);
    Ok(if r.write_error.is_some() || (live && r.in_flight > 0) {
        BAD_TAPE
    } else if !r.divergences.is_empty() {
        DIVERGED
    } else if a.strict && r.unused > 0 {
        UNUSED
    } else {
        exit_code(status)
    })
}

fn exit_code(s: std::process::ExitStatus) -> u8 {
    #[cfg(unix)]
    if let Some(sig) = std::os::unix::process::ExitStatusExt::signal(&s) {
        return 128 + sig as u8;
    }
    s.code().unwrap_or(1) as u8
}

fn summarize(r: &Report) {
    let mut s = format!("wiretape: {} replayed, {} live", r.replayed, r.live);
    if r.unused > 0 {
        s += &format!(", {} recorded but never asked for", r.unused);
    }
    if r.in_flight > 0 {
        s += &format!(", {} still running at exit and not recorded", r.in_flight);
    }
    if let Some(d) = r.divergences.first() {
        // Everything after the first divergence is usually a consequence of it.
        s += &format!("\nfirst divergence: {d}");
        if r.divergences.len() > 1 {
            s += &format!("\n({} more after it)", r.divergences.len() - 1);
        }
    }
    if let Some(e) = &r.write_error {
        s += &format!("\nTAPE INCOMPLETE, a write failed: {e}");
    }
    eprintln!("{s}");
}

/// Runs a tool, or plays back what it printed last time without running it.
fn exec(a: Args) -> Result<u8> {
    let (program, rest) = a.cmd.split_first().ok_or("nothing to run; put the command after --")?;
    let addr = std::env::var("WIRETAPE_PROXY")
        .map_err(|_| "exec only works under wiretape record, replay or fork")?;
    let mut stdin = Vec::new();
    if a.stdin {
        std::io::stdin().read_to_end(&mut stdin)?;
    }
    let argv = serde_json::to_vec(&a.cmd)?;
    let http = ureq::Agent::config_builder().http_status_as_error(false).proxy(None).build().new_agent();
    let post = |path: &str, body: Vec<u8>| -> Result<(u16, Vec<u8>)> {
        let mut r = http.post(format!("http://{addr}{path}")).send(&body[..])?;
        let body = r.body_mut().with_config().limit(u64::MAX).read_to_vec()?;
        Ok((r.status().as_u16(), body))
    };
    let (status, body) = post(TOOL_LOOKUP, pack(&[&argv, &stdin]))?;
    match status {
        200 => {
            let [code, stdout, stderr] = unpack::<3>(&body)?;
            std::io::stdout().write_all(stdout)?;
            std::io::stderr().write_all(stderr)?;
            Ok(std::str::from_utf8(code)?.parse::<i32>()? as u8)
        }
        404 => {
            let [seq, start] = unpack::<2>(&body)?;
            let mut child = Command::new(program)
                .args(rest)
                .stdin(if a.stdin { Stdio::piped() } else { Stdio::null() })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("cannot run {program}: {e}"))?;
            let feed = child.stdin.take().map(|mut pipe| {
                let data = stdin.clone();
                // Off-thread: a tool may fill its stdout before it has read all of its stdin.
                // A tool that ignores stdin closes the pipe early, which is not an error.
                std::thread::spawn(move || drop(pipe.write_all(&data)))
            });
            let o = child.wait_with_output()?;
            if let Some(t) = feed {
                let _ = t.join();
            }
            let code = exit_code(o.status);
            let code_s = code.to_string();
            let record =
                pack(&[seq, start, &argv, code_s.as_bytes(), &stdin, &o.stdout, &o.stderr]);
            let (status, _) = post(TOOL_RECORD, record)?;
            std::io::stdout().write_all(&o.stdout)?;
            std::io::stderr().write_all(&o.stderr)?;
            if status != 200 {
                return Err("the proxy did not record this call".into());
            }
            Ok(code)
        }
        _ => {
            eprintln!("wiretape: {}", String::from_utf8_lossy(&body));
            Ok(DIVERGED)
        }
    }
}

fn label(k: &Kind) -> String {
    match k {
        Kind::Tool(t) => format!("$ {}", t.argv.join(" ").replace('\n', " ")),
        Kind::Http(x) => {
            let body = key::normalize(&x.request, &[]);
            let model = body.as_ref().and_then(|b| b["model"].as_str()).unwrap_or("");
            let end = match x.ending {
                Ending::Complete => "",
                Ending::Truncated => " (cut off)",
                Ending::Unreachable => " (unreachable)",
            };
            format!("{} {} {model}{end}", x.method, x.path)
        }
    }
}

fn show(t: &Tape, n: Option<&String>) -> Result<u8> {
    // A closed pipe (`wiretape show x | head`) is a normal way to stop reading.
    let mut o = std::io::BufWriter::new(std::io::stdout().lock());
    let r = match n {
        Some(n) => {
            let n: u64 = n.parse().map_err(|_| "show takes an event number")?;
            let ev = t.events.iter().find(|e| e.seq == n).ok_or(format!("no event {n}"))?;
            show_one(&mut o, ev)
        }
        None => show_all(&mut o, t),
    };
    match r.and_then(|_| o.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(0),
    }
}

fn show_all(o: &mut impl Write, t: &Tape) -> std::io::Result<()> {
    writeln!(o, "{:>4} {:>6} {:>10} {:>9} {:>9} {:>9} {:>9}  event",
        "#", "status", "start ms", "first ms", "total ms", "in", "out")?;
    let ms = |us: u64| format!("{:.1}", us as f64 / 1000.0);
    let mut sent = 0;
    for e in &t.events {
        let (status, first, i, out) = match &e.kind {
            Kind::Http(x) => {
                sent += x.request.len();
                let first = x.chunks.first().map_or("-".into(), |c| ms(c.0));
                (x.status as i32, first, x.request.len(), x.response.len())
            }
            Kind::Tool(c) => (c.code, "-".into(), c.stdin.len(), c.stdout.len() + c.stderr.len()),
        };
        let label: String = label(&e.kind).chars().take(80).collect();
        writeln!(o, "{:>4} {status:>6} {:>10} {first:>9} {:>9} {i:>9} {out:>9}  {label}",
            e.seq, ms(e.start_us), ms(e.end_us - e.start_us))?;
    }
    writeln!(o, "{} events, {} bytes on disk, {sent} bytes of requests", t.events.len(), t.bytes)
}

fn show_one(o: &mut impl Write, e: &Event) -> std::io::Result<()> {
    let raw = !std::io::stdout().is_terminal();
    let mut put = |title: &str, b: &[u8]| -> std::io::Result<()> {
        writeln!(o, "--- {title}")?;
        match key::normalize(b, &[]) {
            Some(v) => writeln!(o, "{v:#}"),
            None if raw => o.write_all(b),
            // Recorded output can hold escape codes; do not let it drive the terminal.
            None => {
                let clean = |c: char| c.is_control() && c != '\n' && c != '\t';
                writeln!(o, "{}", String::from_utf8_lossy(b).replace(clean, "\u{fffd}"))
            }
        }
    };
    match &e.kind {
        Kind::Http(x) => {
            put(&label(&e.kind), &x.request)?;
            put(&format!("{} in {} chunks", x.status, x.chunks.len()), &x.response)
        }
        Kind::Tool(t) => {
            put(&label(&e.kind), &t.stdin)?;
            put(&format!("stdout (exit {})", t.code), &t.stdout)?;
            put("stderr", &t.stderr)
        }
    }
}

fn diff(a: &Tape, b: &Tape, ignore: &[String]) -> u8 {
    for (x, y) in a.events.iter().zip(&b.events) {
        let why = match (&x.kind, &y.kind) {
            (Kind::Http(p), Kind::Http(q)) if p.method == q.method && p.path == q.path => {
                let mut d = key::diff_bodies(&p.request, &q.request, ignore);
                let side = if d.is_empty() { "response" } else { "request" };
                if d.is_empty() && p.status != q.status {
                    d.push(format!("status {} became {}", p.status, q.status));
                } else if d.is_empty() {
                    d = key::diff_bodies(&p.response, &q.response, &[]);
                }
                (!d.is_empty()).then(|| format!("{side}\n  {}", d.join("\n  ")))
            }
            (Kind::Tool(p), Kind::Tool(q)) if p.argv == q.argv => {
                (p != q).then(|| "same command, different input or result".to_string())
            }
            (p, q) => Some(format!("\n  a: {}\n  b: {}", label(p), label(q))),
        };
        if let Some(why) = why {
            println!("first difference at event {}: {why}", x.seq);
            return DIVERGED;
        }
    }
    if a.events.len() != b.events.len() {
        println!("same until one ends: {} events against {}", a.events.len(), b.events.len());
        return DIVERGED;
    }
    println!("same: {} events", a.events.len());
    0
}
