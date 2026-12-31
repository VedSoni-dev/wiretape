//! The tape: an append-only log of everything an agent exchanged with the outside world.
//!
//! ```text
//! file  = magic, frame*
//! frame = len:u32le, chain:[u8;32], payload[len]
//! chain = blake3(previous chain || payload)
//! ```
//!
//! Each frame is one `write(2)`, so a killed process leaves at most one short frame at the end,
//! which the reader drops and reports. The chain makes any other change to the file an error.
//!
//! Agents resend their whole history on every turn, so storing request bodies verbatim costs
//! O(turns²). A body is stored instead as a splice of a recent one: shared prefix, shared
//! suffix, and the bytes in between.

use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

const MAGIC: &[u8; 8] = b"WTAPE\0\x01\n";
/// How many recent bodies to consider as a splice base. Covers a few interleaved subagents.
const WINDOW: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ending {
    Complete,
    /// The response stopped early, because either side hung up. Replay stops at the same byte.
    Truncated,
    /// No response at all: DNS, TCP or TLS failed.
    Unreachable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    pub method: String,
    pub path: String,
    pub request: Vec<u8>,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// (microseconds since the request arrived, length) for each read from upstream.
    pub chunks: Vec<(u64, u32)>,
    pub response: Vec<u8>,
    pub ending: Ending,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCall {
    pub argv: Vec<String>,
    pub stdin: Vec<u8>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Http(Exchange),
    Tool(ToolCall),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// Order in which the agent started things. Frames are in order of completion.
    pub seq: u64,
    pub start_us: u64,
    pub end_us: u64,
    pub kind: Kind,
}

#[derive(Serialize, Deserialize)]
struct Splice {
    base: usize,
    prefix: usize,
    suffix: usize,
}

#[derive(Serialize, Deserialize)]
enum MetaKind {
    Http {
        method: String,
        path: String,
        status: u16,
        headers: Vec<(String, String)>,
        chunks: Vec<(u64, u32)>,
        ending: Ending,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        splice: Option<Splice>,
    },
    Tool {
        argv: Vec<String>,
        code: i32,
    },
}

#[derive(Serialize, Deserialize)]
struct Meta {
    seq: u64,
    start_us: u64,
    end_us: u64,
    kind: MetaKind,
}

/// Length-prefixed concatenation. Also used on the wire between `wiretape exec` and the proxy.
pub fn pack(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.len() + 4).sum());
    for p in parts {
        out.extend((p.len() as u32).to_le_bytes());
        out.extend(*p);
    }
    out
}

pub fn unpack<const N: usize>(mut buf: &[u8]) -> Result<[&[u8]; N]> {
    let mut out = [&buf[..0]; N];
    for slot in &mut out {
        let (len, rest) = buf.split_first_chunk::<4>().ok_or("short field")?;
        let len = u32::from_le_bytes(*len) as usize;
        if rest.len() < len {
            return Err("short field".into());
        }
        (*slot, buf) = rest.split_at(len);
    }
    if !buf.is_empty() {
        return Err("trailing bytes".into());
    }
    Ok(out)
}

fn splice(base: &[u8], new: &[u8]) -> (usize, usize) {
    let max = base.len().min(new.len());
    let prefix = base.iter().zip(new).take_while(|(a, b)| a == b).count();
    let suffix = base
        .iter()
        .rev()
        .zip(new.iter().rev())
        .take(max - prefix)
        .take_while(|(a, b)| a == b)
        .count();
    (prefix, suffix)
}

pub struct Writer {
    file: File,
    chain: [u8; 32],
    frames: usize,
    recent: VecDeque<(usize, Vec<u8>)>,
}

impl Writer {
    /// Creates a tape, readable only by its owner: prompts and tool output are in it.
    /// Refuses to overwrite.
    pub fn create(path: &Path) -> Result<Self> {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut file = o
            .open(path)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        file.write_all(MAGIC)?;
        Ok(Self {
            file,
            chain: *blake3::hash(MAGIC).as_bytes(),
            frames: 0,
            recent: VecDeque::new(),
        })
    }

    pub fn append(&mut self, ev: &Event) -> Result<()> {
        let empty: &[u8] = &[];
        let (kind, a, b, c) = match &ev.kind {
            Kind::Http(x) => {
                let best = self
                    .recent
                    .iter()
                    .map(|(i, body)| (*i, splice(body, &x.request)))
                    .max_by_key(|(_, (p, s))| p + s)
                    .filter(|(_, (p, s))| p + s > 64);
                let (middle, splice) = match best {
                    Some((base, (prefix, suffix))) => (
                        &x.request[prefix..x.request.len() - suffix],
                        Some(Splice { base, prefix, suffix }),
                    ),
                    None => (&x.request[..], None),
                };
                let kind = MetaKind::Http {
                    method: x.method.clone(),
                    path: x.path.clone(),
                    status: x.status,
                    headers: x.headers.clone(),
                    chunks: x.chunks.clone(),
                    ending: x.ending,
                    splice,
                };
                (kind, middle, &x.response[..], empty)
            }
            Kind::Tool(t) => {
                let kind = MetaKind::Tool { argv: t.argv.clone(), code: t.code };
                (kind, &t.stdin[..], &t.stdout[..], &t.stderr[..])
            }
        };
        let meta = Meta { seq: ev.seq, start_us: ev.start_us, end_us: ev.end_us, kind };
        let payload = pack(&[&serde_json::to_vec(&meta)?, a, b, c]);
        let len = u32::try_from(payload.len()).map_err(|_| "event larger than 4 GiB")?;
        let chain = link(&self.chain, &payload);

        let mut frame = Vec::with_capacity(36 + payload.len());
        frame.extend(len.to_le_bytes());
        frame.extend(chain);
        frame.extend(payload);
        self.file.write_all(&frame)?;

        if let Kind::Http(x) = &ev.kind {
            if self.recent.len() == WINDOW {
                self.recent.pop_front();
            }
            self.recent.push_back((self.frames, x.request.clone()));
        }
        self.chain = chain;
        self.frames += 1;
        Ok(())
    }
}

fn link(prev: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(prev).update(payload);
    *h.finalize().as_bytes()
}

#[derive(Debug)]
pub struct Tape {
    /// Sorted by `seq`.
    pub events: Vec<Event>,
    /// Bytes of an unfinished frame dropped from the end. Zero for a clean tape.
    pub torn: usize,
    /// Size on disk.
    pub bytes: usize,
}

impl Tape {
    pub fn open(path: &Path) -> Result<Self> {
        let data =
            std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::parse(&data).map_err(|e| format!("{}: {e}", path.display()).into())
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut rest = data.strip_prefix(MAGIC).ok_or("not a wiretape file")?;
        let mut chain = *blake3::hash(MAGIC).as_bytes();
        let mut events: Vec<Event> = Vec::new();
        while !rest.is_empty() {
            let frame = events.len();
            let Some((head, body)) = rest.split_at_checked(36) else { break };
            let len = u32::from_le_bytes(head[..4].try_into()?) as usize;
            let Some((payload, next)) = body.split_at_checked(len) else { break };
            chain = link(&chain, payload);
            if chain != head[4..] {
                return Err(format!("frame {frame} does not match its hash").into());
            }
            let ev = decode(payload, &events).map_err(|e| format!("frame {frame}: {e}"))?;
            events.push(ev);
            rest = next;
        }
        events.sort_by_key(|e| e.seq);
        Ok(Self { events, torn: rest.len(), bytes: data.len() })
    }
}

/// `earlier` is in frame order, which is what splice bases index into.
fn decode(payload: &[u8], earlier: &[Event]) -> Result<Event> {
    let [meta, a, b, c] = unpack::<4>(payload)?;
    let meta: Meta = serde_json::from_slice(meta)?;
    let kind = match meta.kind {
        MetaKind::Tool { argv, code } => {
            Kind::Tool(ToolCall { argv, stdin: a.into(), stdout: b.into(), stderr: c.into(), code })
        }
        MetaKind::Http { method, path, status, headers, chunks, ending, splice } => {
            let request = match splice {
                None => a.to_vec(),
                Some(s) => {
                    let Some(Event { kind: Kind::Http(x), .. }) = earlier.get(s.base) else {
                        return Err("splice base is not an earlier request".into());
                    };
                    let base = &x.request;
                    let tail = base.len().checked_sub(s.suffix).ok_or("bad splice")?;
                    let prefix = base.get(..s.prefix).ok_or("bad splice")?;
                    [prefix, a, &base[tail..]].concat()
                }
            };
            if chunks.iter().map(|c| c.1 as usize).sum::<usize>() != b.len() {
                return Err("chunk table does not cover the response".into());
            }
            let response = b.to_vec();
            Kind::Http(Exchange { method, path, request, status, headers, chunks, response, ending })
        }
    };
    Ok(Event { seq: meta.seq, start_us: meta.start_us, end_us: meta.end_us, kind })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http(seq: u64, request: Vec<u8>) -> Event {
        Event {
            seq,
            start_us: seq * 10,
            end_us: seq * 10 + 5,
            kind: Kind::Http(Exchange {
                method: "POST".into(),
                path: "/anthropic/v1/messages".into(),
                request,
                status: 200,
                headers: vec![("content-type".into(), "text/event-stream".into())],
                chunks: vec![(1, 2), (3, 1)],
                response: b"abc".to_vec(),
                ending: Ending::Complete,
            }),
        }
    }

    fn write(name: &str, events: &[Event]) -> Vec<u8> {
        let p = std::env::temp_dir().join(format!("wiretape-{}-{name}.tape", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let mut w = Writer::create(&p).unwrap();
        events.iter().for_each(|e| w.append(e).unwrap());
        let data = std::fs::read(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        data
    }

    fn turns(n: usize) -> Vec<Event> {
        let mut history = String::new();
        (0..n)
            .map(|i| {
                history += &format!(r#"{{"role":"user","content":"turn {i} {}"}},"#, "z".repeat(900));
                http(i as u64, format!(r#"{{"messages":[{history}],"stream":true}}"#).into())
            })
            .collect()
    }

    #[test]
    fn round_trips_including_out_of_order_completion() {
        let mut evs = turns(12);
        evs.push(Event {
            seq: 12,
            start_us: 0,
            end_us: 1,
            kind: Kind::Tool(ToolCall {
                argv: vec!["ls".into(), "-la".into()],
                stdin: vec![],
                stdout: vec![0, 159, 146, 150],
                stderr: b"warn".to_vec(),
                code: 2,
            }),
        });
        evs.swap(3, 7);
        let tape = Tape::parse(&write("round", &evs)).unwrap();
        evs.sort_by_key(|e| e.seq);
        assert_eq!(tape.events, evs);
        assert_eq!(tape.torn, 0);
    }

    #[test]
    fn growing_history_is_stored_once() {
        let evs = turns(100);
        let sent: usize = evs
            .iter()
            .map(|e| match &e.kind {
                Kind::Http(x) => x.request.len(),
                _ => 0,
            })
            .sum();
        let size = write("grow", &evs).len();
        assert!(size * 20 < sent, "{size} bytes on disk for {sent} sent");
    }

    #[test]
    fn a_cut_at_any_byte_keeps_every_finished_frame() {
        let evs = turns(4);
        let ends: Vec<usize> = (0..=4).map(|n| write("cut", &evs[..n]).len()).collect();
        let data = write("cut", &evs);
        for cut in MAGIC.len()..=data.len() {
            let tape = Tape::parse(&data[..cut]).unwrap();
            let whole = ends.iter().filter(|e| **e <= cut).count() - 1;
            assert_eq!(tape.events, evs[..whole], "cut at {cut}");
            assert_eq!(tape.torn, cut - ends[whole]);
        }
    }

    #[test]
    fn no_flipped_byte_goes_unnoticed() {
        let data = write("flip", &turns(3));
        for i in 0..data.len() {
            let mut bad = data.clone();
            bad[i] ^= 0x40;
            // A damaged length can look like a short last frame; that still reports `torn`.
            assert!(Tape::parse(&bad).map_or(true, |t| t.torn > 0), "byte {i}");
        }
    }

    #[test]
    fn splice_never_overlaps() {
        for (a, b) in [("aaaa", "aaaaaa"), ("aaaaaa", "aaaa"), ("", "x"), ("ab", "ab")] {
            let (p, s) = splice(a.as_bytes(), b.as_bytes());
            assert!(p + s <= a.len().min(b.len()));
            let rebuilt = [&a[..p], &b[p..b.len() - s], &a[a.len() - s..]].concat();
            assert_eq!(rebuilt, b);
        }
    }
}
