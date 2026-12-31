//! Just enough HTTP/1.1 server for local clients. Upstream HTTP and TLS are ureq's job.

use crate::Result;
use std::io::{BufRead, Read, Write};

const MAX_HEAD: u64 = 256 * 1024;

pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub keep_alive: bool,
    /// HTTP/1.0 clients do not understand chunked responses.
    pub http10: bool,
}

fn line(r: &mut impl BufRead, budget: &mut u64) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let n = r.by_ref().take(*budget).read_until(b'\n', &mut buf)? as u64;
    *budget -= n;
    if n == 0 {
        return Ok(None);
    }
    if buf.pop() != Some(b'\n') {
        return Err("header line cut short or too long".into());
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(String::from_utf8(buf)?))
}

/// Reads one request. `Ok(None)` means the client closed an idle connection.
pub fn read_request(r: &mut impl BufRead, w: &mut impl Write) -> Result<Option<Request>> {
    let mut budget = MAX_HEAD;
    let Some(first) = line(r, &mut budget)? else { return Ok(None) };
    let mut it = first.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (it.next(), it.next(), it.next(), it.next())
    else {
        return Err("malformed request line".into());
    };
    if !path.starts_with('/') {
        return Err("only origin-form request targets are supported".into());
    }
    let http10 = version == "HTTP/1.0";
    let mut headers = Vec::new();
    loop {
        let l = line(r, &mut budget)?.ok_or("connection closed inside headers")?;
        if l.is_empty() {
            break;
        }
        let (k, v) = l.split_once(':').ok_or("malformed header")?;
        headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
    }
    let get = |name: &str| headers.iter().find(|h| h.0 == name).map(|h| h.1.as_str());
    let has = |name: &str, token: &str| {
        get(name).is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    };
    if has("expect", "100-continue") {
        w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        w.flush()?;
    }
    let mut body = Vec::new();
    if has("transfer-encoding", "chunked") {
        loop {
            let mut budget = 1024;
            let l = line(r, &mut budget)?.ok_or("connection closed inside body")?;
            let size = u64::from_str_radix(l.split(';').next().unwrap_or("").trim(), 16)?;
            if size == 0 {
                let mut budget = MAX_HEAD;
                while !line(r, &mut budget)?.ok_or("closed inside trailers")?.is_empty() {}
                break;
            }
            read_exactly(r, size, &mut body)?;
            if !line(r, &mut 2)?.is_some_and(|l| l.is_empty()) {
                return Err("malformed chunk".into());
            }
        }
    } else if let Some(n) = get("content-length") {
        read_exactly(r, n.parse()?, &mut body)?;
    }
    let keep_alive = !http10 && !has("connection", "close");
    let (method, path) = (method.to_string(), path.to_string());
    Ok(Some(Request { method, path, headers, body, keep_alive, http10 }))
}

fn read_exactly(r: &mut impl BufRead, n: u64, out: &mut Vec<u8>) -> Result<()> {
    if r.by_ref().take(n).read_to_end(out)? as u64 != n {
        return Err("connection closed inside body".into());
    }
    Ok(())
}

/// Streams one response. Each piece goes out in a single write, so it is a single packet
/// when it fits. Dropping this without `finish` leaves the client with a truncated body.
pub struct Responder<'a, W: Write> {
    w: &'a mut W,
    chunked: bool,
    body: bool,
}

impl<'a, W: Write> Responder<'a, W> {
    pub fn start(
        w: &'a mut W,
        req: &Request,
        status: u16,
        headers: &[(String, String)],
    ) -> std::io::Result<Self> {
        let body = req.method != "HEAD" && !matches!(status, 100..=199 | 204 | 304);
        let chunked = body && !req.http10;
        let mut head = format!("HTTP/1.1 {status} \r\n");
        for (k, v) in headers {
            head += &format!("{k}: {v}\r\n");
        }
        if chunked {
            head += "transfer-encoding: chunked\r\n";
        }
        if !req.keep_alive {
            head += "connection: close\r\n";
        }
        head += "\r\n";
        w.write_all(head.as_bytes())?;
        w.flush()?;
        Ok(Self { w, chunked, body })
    }

    pub fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        if !self.body || data.is_empty() {
            return Ok(());
        }
        if self.chunked {
            let mut buf = format!("{:x}\r\n", data.len()).into_bytes();
            buf.extend_from_slice(data);
            buf.extend_from_slice(b"\r\n");
            self.w.write_all(&buf)?;
        } else {
            self.w.write_all(data)?;
        }
        self.w.flush()
    }

    pub fn finish(self) -> std::io::Result<()> {
        if self.chunked {
            self.w.write_all(b"0\r\n\r\n")?;
        }
        self.w.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(s: &str) -> Result<Option<Request>> {
        read_request(&mut s.as_bytes(), &mut Vec::new())
    }

    #[test]
    fn reads_sized_and_chunked_bodies() {
        let a = read("POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello").unwrap().unwrap();
        assert_eq!((a.body.as_slice(), a.keep_alive), (&b"hello"[..], true));
        let b = read(
            "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
             3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\n\r\n",
        );
        let b = b.unwrap().unwrap();
        assert_eq!((b.body.as_slice(), b.keep_alive), (&b"hello"[..], false));
    }

    #[test]
    fn rejects_broken_requests() {
        assert!(read("").unwrap().is_none());
        for bad in [
            "GET /x\r\n\r\n",
            "GET http://evil/ HTTP/1.1\r\n\r\n",
            "GET /x HTTP/1.1\r\nHost",
            "POST /x HTTP/1.1\r\nContent-Length: 9\r\n\r\nshort",
            "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcdef",
        ] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn answers_expect_continue() {
        let mut out = Vec::new();
        let mut req = "POST /x HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\na".as_bytes();
        read_request(&mut req, &mut out).unwrap();
        assert!(out.starts_with(b"HTTP/1.1 100"));
    }
}
