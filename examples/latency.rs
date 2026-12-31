//! What the proxy costs: the same small request sent directly to a local upstream, through a
//! recording proxy, and answered from the tape. One keep-alive connection per path.
//!
//!     cargo run --release --example latency

use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Instant;
use wiretape::http::{read_request, Responder};
use wiretape::proxy::{Config, Proxy};
use wiretape::tape::{Tape, Writer};

const N: usize = 20_000;
const WARMUP: usize = 1_000;

fn upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            std::thread::spawn(move || {
                c.set_nodelay(true).unwrap();
                let mut w = c.try_clone().unwrap();
                let mut r = BufReader::new(c);
                while let Ok(Some(req)) = read_request(&mut r, &mut w) {
                    let mut out = Responder::start(&mut w, &req, 200, &[]).unwrap();
                    out.send(&[b'x'; 512]).unwrap();
                    out.finish().unwrap();
                }
            });
        }
    });
    addr
}

/// Every body is different, as an agent's are, so replay does a real lookup each time.
fn body(i: usize) -> String {
    let text = "lorem ipsum ".repeat(170);
    format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{i} {text}"}}]}}"#)
}

fn run(name: &str, addr: SocketAddr, path: &str) -> [f64; 3] {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_nodelay(true).unwrap();
    let mut buf = [0u8; 4096];
    let mut us = Vec::with_capacity(N);
    for i in 0..N + WARMUP {
        let b = body(i);
        let req = format!("POST {path} HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\n\r\n{b}", b.len());
        let t = Instant::now();
        c.write_all(req.as_bytes()).unwrap();
        let mut tail = [0u8; 5];
        while &tail != b"0\r\n\r\n" {
            let n = c.read(&mut buf).unwrap();
            assert!(n > 0, "{name}: connection closed");
            let k = n.min(5);
            tail.rotate_left(k);
            tail[5 - k..].copy_from_slice(&buf[n - k..n]);
        }
        if i >= WARMUP {
            us.push(t.elapsed().as_nanos() as f64 / 1000.0);
        }
    }
    us.sort_by(f64::total_cmp);
    let p = [0.5, 0.99, 0.999].map(|q| us[(us.len() as f64 * q) as usize]);
    println!("{name:<22} {:>8.1} {:>8.1} {:>8.1}", p[0], p[1], p[2]);
    p
}

fn main() {
    let up = upstream();
    let file = std::env::temp_dir().join(format!("wiretape-latency-{}.tape", std::process::id()));
    println!("{N} requests of {} bytes, microseconds", body(0).len());
    println!("{:<22} {:>8} {:>8} {:>8}", "", "p50", "p99", "p99.9");
    let direct = run("direct", up, "/up/v1");
    let rec = Proxy::start(Config {
        upstreams: vec![("up".into(), format!("http://{up}"))],
        live: true,
        out: Some(Writer::create(&file).unwrap()),
        ..Default::default()
    })
    .unwrap();
    let recorded = run("record", rec.addr, "/up/v1");
    rec.finish(std::time::Duration::from_secs(1));

    let t = Instant::now();
    let tape = Tape::open(&file).unwrap();
    let (events, mb, load) = (tape.events.len(), tape.bytes as f64 / 1e6, t.elapsed());
    let rep = Proxy::start(Config { source: Some(tape), ..Default::default() }).unwrap();
    run("replay", rep.addr, "/up/v1");
    assert!(rep.finish(Default::default()).divergences.is_empty());
    std::fs::remove_file(&file).unwrap();

    println!("\nrecording adds {:.1} us at the median", recorded[0] - direct[0]);
    println!("loaded and verified {events} events ({mb:.1} MB) in {:.0} ms", load.as_secs_f64() * 1e3);
}
