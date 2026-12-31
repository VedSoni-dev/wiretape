//! Request identity: when are two requests "the same", and if not, where do they differ?

use serde_json::Value;

/// Query parameters that carry credentials. Redacted before a path is stored or hashed.
const SECRET_PARAMS: [&str; 4] = ["key", "api_key", "api-key", "access_token"];

pub fn redact_path(path: &str) -> String {
    let Some((base, query)) = path.split_once('?') else {
        return path.to_string();
    };
    let parts: Vec<String> = query
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((k, _)) if SECRET_PARAMS.contains(&k.to_ascii_lowercase().as_str()) => {
                format!("{k}=REDACTED")
            }
            _ => p.to_string(),
        })
        .collect();
    format!("{base}?{}", parts.join("&"))
}

/// Removes the value at a JSON pointer. A `*` segment matches every key or index.
fn remove(v: &mut Value, segs: &[String]) {
    let Some((head, rest)) = segs.split_first() else {
        return;
    };
    match v {
        Value::Object(m) if head == "*" && rest.is_empty() => m.clear(),
        Value::Object(m) if head == "*" => m.values_mut().for_each(|c| remove(c, rest)),
        Value::Object(m) if rest.is_empty() => {
            m.remove(head);
        }
        Value::Object(m) => {
            if let Some(c) = m.get_mut(head) {
                remove(c, rest)
            }
        }
        Value::Array(a) if head == "*" && rest.is_empty() => a.clear(),
        Value::Array(a) if head == "*" => a.iter_mut().for_each(|c| remove(c, rest)),
        Value::Array(a) => {
            // Blank rather than remove, so later indices keep their meaning.
            if let Some(c) = head.parse::<usize>().ok().and_then(|i| a.get_mut(i)) {
                if rest.is_empty() {
                    *c = Value::Null
                } else {
                    remove(c, rest)
                }
            }
        }
        _ => {}
    }
}

/// Parses a body as JSON with ignored paths removed. `None` if it is not JSON.
pub fn normalize(body: &[u8], ignore: &[String]) -> Option<Value> {
    let mut v: Value = serde_json::from_slice(body).ok()?;
    for ptr in ignore {
        let segs: Vec<String> = ptr
            .split('/')
            .skip(1)
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect();
        remove(&mut v, &segs);
    }
    Some(v)
}

/// Canonical bytes: serde_json's map is ordered, so key order and whitespace do not matter.
pub fn canonical(body: &[u8], ignore: &[String]) -> Vec<u8> {
    match normalize(body, ignore) {
        Some(v) => serde_json::to_vec(&v).expect("a Value always serializes"),
        None => body.to_vec(),
    }
}

pub fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for p in parts {
        // Length-prefixed, so ("ab","c") and ("a","bc") cannot collide.
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    *h.finalize().as_bytes()
}

fn snippet(v: &Value) -> String {
    let s = v.to_string();
    if s.chars().count() <= 100 {
        return s;
    }
    s.chars().take(97).collect::<String>() + "..."
}

/// For two long strings the interesting part is where they part ways, not how they start.
fn string_diff(a: &str, b: &str) -> (String, String) {
    let same = a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count();
    let from = same.saturating_sub(20);
    let cut = |s: &str| {
        let t: String = s.chars().skip(from).take(80).collect();
        let lead = if from > 0 { "..." } else { "" };
        let tail = if s.chars().count() > from + 80 { "..." } else { "" };
        format!("{:?}", format!("{lead}{t}{tail}"))
    };
    (cut(a), cut(b))
}

/// Lists up to `max` differences as `pointer: recorded X, got Y`.
pub fn diff(recorded: &Value, got: &Value, at: &str, out: &mut Vec<String>, max: usize) {
    if out.len() >= max || recorded == got {
        return;
    }
    let here = if at.is_empty() { "/" } else { at };
    match (recorded, got) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                let p = format!("{at}/{}", k.replace('~', "~0").replace('/', "~1"));
                entry(a.get(k), b.get(k), &p, out, max);
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for i in 0..a.len().max(b.len()) {
                entry(a.get(i), b.get(i), &format!("{at}/{i}"), out, max);
            }
        }
        (Value::String(a), Value::String(b)) => {
            let (a, b) = string_diff(a, b);
            out.push(format!("{here}: recorded {a}, got {b}"));
        }
        (a, b) => out.push(format!("{here}: recorded {}, got {}", snippet(a), snippet(b))),
    }
}

fn entry(a: Option<&Value>, b: Option<&Value>, p: &str, out: &mut Vec<String>, max: usize) {
    if out.len() >= max {
        return;
    }
    match (a, b) {
        (Some(a), Some(b)) => diff(a, b, p, out, max),
        (Some(a), None) => out.push(format!("{p}: recorded {}, now missing", snippet(a))),
        (None, Some(b)) => out.push(format!("{p}: not recorded, got {}", snippet(b))),
        (None, None) => {}
    }
}

pub fn diff_bodies(recorded: &[u8], got: &[u8], ignore: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    match (normalize(recorded, ignore), normalize(got, ignore)) {
        (Some(a), Some(b)) => diff(&a, &b, "", &mut out, 3),
        _ if recorded != got => {
            let i = recorded.iter().zip(got).take_while(|(a, b)| a == b).count();
            out.push(format!("bodies differ from byte {i}"));
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn key_order_and_whitespace_do_not_change_identity() {
        let a = canonical(br#"{"b":1,"a":[1, 2]}"#, &[]);
        assert_eq!(a, canonical(br#"{ "a":[1,2],"b":1 }"#, &[]));
        assert_ne!(a, canonical(br#"{"a":[2,1],"b":1}"#, &[]));
    }

    #[test]
    fn ignored_paths_are_removed_with_wildcards() {
        let ig = vec!["/messages/*/id".to_string(), "/metadata".to_string()];
        let a = br#"{"metadata":{"u":1},"messages":[{"id":1,"t":"x"},{"id":2,"t":"y"}]}"#;
        let b = br#"{"messages":[{"id":9,"t":"x"},{"t":"y"}]}"#;
        assert_eq!(canonical(a, &ig), canonical(b, &ig));
    }

    #[test]
    fn hash_parts_are_unambiguous() {
        assert_ne!(hash(&[b"ab", b"c"]), hash(&[b"a", b"bc"]));
    }

    #[test]
    fn credentials_in_the_query_are_redacted() {
        assert_eq!(redact_path("/g/x?alt=sse&key=AIza"), "/g/x?alt=sse&key=REDACTED");
        assert_eq!(redact_path("/g/x"), "/g/x");
    }

    #[test]
    fn diff_points_at_the_change_inside_a_long_string() {
        let long = "x".repeat(500);
        let mut out = vec![];
        diff(
            &json!({"m":[{"c": format!("{long}A")}]}),
            &json!({"m":[{"c": format!("{long}B")}]}),
            "",
            &mut out,
            3,
        );
        assert_eq!(out.len(), 1);
        assert!(out[0].starts_with("/m/0/c:"), "{}", out[0]);
        assert!(out[0].contains("xA\"") && out[0].contains("xB\""), "{}", out[0]);
    }

    #[test]
    fn diff_reports_missing_and_added_keys() {
        let mut out = vec![];
        diff(&json!({"a":1}), &json!({"b":2}), "", &mut out, 3);
        assert_eq!(out, ["/a: recorded 1, now missing", "/b: not recorded, got 2"]);
    }
}
