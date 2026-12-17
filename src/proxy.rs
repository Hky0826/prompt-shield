//! Low-latency HTTP/1.1 Guardrail Middleware exposing /health, /stats, /v1/guard/request, and /v1/guard/response.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use crate::injection::{check_canary_leak, inspect_prompt, FirewallConfig};
use crate::pii::{redact_and_tokenize, rehydrate, PiiVault, RehydratePolicy};
use crate::schema_repair::repair_and_validate_json;

#[derive(Default)]
pub struct ShieldStats {
    pub requests_inspected: AtomicU64,
    pub injections_blocked: AtomicU64,
    pub canary_leaks_blocked: AtomicU64,
    pub pii_tokens_redacted: AtomicU64,
}

pub fn serve(addr: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    let stats = Arc::new(ShieldStats::default());
    println!("prompt-shield guardrail proxy listening on http://{addr}");
    for stream in listener.incoming() {
        if let Ok(sock) = stream {
            let st = Arc::clone(&stats);
            thread::spawn(move || {
                let _ = handle_conn(sock, &st);
            });
        }
    }
    Ok(())
}

fn handle_conn(mut stream: TcpStream, stats: &ShieldStats) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.trim_end().split_whitespace().collect();
    if parts.len() < 2 {
        return write_http(&mut stream, 400, "Bad Request", r#"{"error":"bad request"}"#);
    }
    let (method, path) = (parts[0], parts[1]);

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("Content-Length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut buf = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut buf)?;
    }
    let body = String::from_utf8_lossy(&buf);
    let (code, reason, json) = dispatch_request(stats, method, path, &body);
    write_http(&mut stream, code, reason, &json)
}

pub fn dispatch_request(
    stats: &ShieldStats,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, &'static str, String) {
    match (method, path) {
        ("GET", "/health") => (200, "OK", r#"{"status":"ok"}"#.into()),
        ("GET", "/stats") => (
            200,
            "OK",
            format!(
                r#"{{"requests_inspected":{},"injections_blocked":{},"canary_leaks_blocked":{},"pii_tokens_redacted":{}}}"#,
                stats.requests_inspected.load(Ordering::Relaxed),
                stats.injections_blocked.load(Ordering::Relaxed),
                stats.canary_leaks_blocked.load(Ordering::Relaxed),
                stats.pii_tokens_redacted.load(Ordering::Relaxed),
            ),
        ),
        ("POST", "/v1/guard/request") => {
            stats.requests_inspected.fetch_add(1, Ordering::Relaxed);
            let prompt = extract_json_str(body, "prompt").unwrap_or_else(|| body.to_string());
            let assessment = inspect_prompt(&FirewallConfig::default(), &prompt);
            if assessment.blocked {
                stats.injections_blocked.fetch_add(1, Ordering::Relaxed);
                return (
                    403,
                    "Forbidden",
                    format!(
                        r#"{{"blocked":true,"risk_score":{:.2},"triggers":[{}]}}"#,
                        assessment.risk_score,
                        assessment
                            .triggers
                            .iter()
                            .map(|t| format!(r#""{}""#, escape_json(t)))
                            .collect::<Vec<_>>()
                            .join(",")
                    ),
                );
            }
            let mut vault = PiiVault::default();
            let sanitized = redact_and_tokenize(&prompt, &mut vault);
            stats
                .pii_tokens_redacted
                .fetch_add(vault.token_to_raw.len() as u64, Ordering::Relaxed);
            (
                200,
                "OK",
                format!(
                    r#"{{"blocked":false,"risk_score":{:.2},"pii_redacted":{},"sanitized_prompt":"{}"}}"#,
                    assessment.risk_score,
                    vault.token_to_raw.len(),
                    escape_json(&sanitized)
                ),
            )
        }
        ("POST", "/v1/guard/response") => {
            let output = extract_json_str(body, "output").unwrap_or_else(|| body.to_string());
            let canary = extract_json_str(body, "canary").unwrap_or_default();
            if check_canary_leak(&output, &canary) {
                stats.canary_leaks_blocked.fetch_add(1, Ordering::Relaxed);
                return (
                    403,
                    "Forbidden",
                    r#"{"blocked":true,"reason":"canary_token_leak_detected"}"#.into(),
                );
            }
            let repaired = repair_and_validate_json(&output, &[])
                .unwrap_or_else(|_| rehydrate(&output, &PiiVault::default(), &RehydratePolicy::default()));
            (
                200,
                "OK",
                format!(r#"{{"blocked":false,"output":"{}"}}"#, escape_json(&repaired)),
            )
        }
        _ => (404, "Not Found", r#"{"error":"route not found"}"#.into()),
    }
}

fn extract_json_str(body: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let pos = body.find(&needle)?;
    let rest = &body[pos + needle.len()..];
    let colon = rest.find(':')?;
    let val_part = rest[colon + 1..].trim_start();
    if !val_part.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = val_part[1..].chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => out.push(other),
                }
            }
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn write_http(stream: &mut TcpStream, code: u16, reason: &str, body: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}
