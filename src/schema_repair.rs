//! Deterministic JSON output extractor, syntax repairer, and required-key validator.

/// Extracts JSON from markdown fences/prose, repairs trailing commas and unclosed delimiters,
/// and validates that all `required_keys` appear as top-level object keys.
pub fn repair_and_validate_json(raw: &str, required_keys: &[&str]) -> Result<String, String> {
    let extracted = extract_json_slice(raw.trim());
    let balanced = balance_json_delimiters(&extracted);
    let cleaned = strip_trailing_commas(&balanced);

    // Structural validation using lightweight recursive-descent parser
    let keys = parse_top_level_object_keys(&cleaned)?;
    for &req in required_keys {
        if !keys.iter().any(|k| k == req) {
            return Err(format!("missing required JSON key '{req}'"));
        }
    }
    Ok(cleaned)
}

fn extract_json_slice(s: &str) -> String {
    let mut inner = s;
    if let Some(fence_start) = s.find("```") {
        let after_ticks = &s[fence_start + 3..];
        let after_lang = after_ticks.find('\n').map(|i| &after_ticks[i + 1..]).unwrap_or(after_ticks);
        if let Some(end_fence) = after_lang.find("```") {
            inner = after_lang[..end_fence].trim();
        } else {
            inner = after_lang.trim();
        }
    }
    let start = inner.find(|c| c == '{' || c == '[').unwrap_or(0);
    inner[start..].trim().to_string()
}

fn strip_trailing_commas(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut in_str = false;
    let mut escaped = false;

    for i in 0..chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                continue;
            }
        }
        out.push(c);
    }
    out
}

fn balance_json_delimiters(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    let mut stack: Vec<char> = Vec::new();
    let mut in_str = false;
    let mut escaped = false;

    for c in s.chars() {
        out.push(c);
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' => stack.push('}'),
            '[' => stack.push(']'),
            '}' | ']' => {
                if stack.last() == Some(&c) {
                    stack.pop();
                }
            }
            _ => {}
        }
    }

    if in_str {
        out.push('"');
    }
    while let Some(close) = stack.pop() {
        out.push(close);
    }
    out
}

fn parse_top_level_object_keys(s: &str) -> Result<Vec<String>, String> {
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return Err("expected top-level JSON object '{'".into());
    }
    pos += 1;
    let mut keys = Vec::new();
    skip_ws(bytes, &mut pos);
    if bytes.get(pos) == Some(&b'}') {
        return Ok(keys);
    }
    loop {
        skip_ws(bytes, &mut pos);
        let key = parse_str(bytes, &mut pos)?;
        keys.push(key);
        skip_ws(bytes, &mut pos);
        if bytes.get(pos) != Some(&b':') {
            return Err("expected ':' after object key".into());
        }
        pos += 1;
        skip_value(bytes, &mut pos)?;
        skip_ws(bytes, &mut pos);
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => {
                pos += 1;
                skip_ws(bytes, &mut pos);
                if pos != bytes.len() {
                    return Err("trailing characters after JSON object".into());
                }
                return Ok(keys);
            }
            _ => return Err("expected ',' or '}' in JSON object".into()),
        }
    }
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn parse_str(b: &[u8], pos: &mut usize) -> Result<String, String> {
    if b.get(*pos) != Some(&b'"') {
        return Err("expected '\"' for JSON string".into());
    }
    *pos += 1;
    let start = *pos;
    while *pos < b.len() {
        let ch = b[*pos];
        *pos += 1;
        if ch == b'\\' {
            if *pos >= b.len() {
                return Err("unterminated escape".into());
            }
            *pos += 1;
        } else if ch == b'"' {
            return Ok(String::from_utf8_lossy(&b[start..*pos - 1]).into_owned());
        }
    }
    Err("unterminated JSON string".into())
}

fn skip_value(b: &[u8], pos: &mut usize) -> Result<(), String> {
    skip_ws(b, pos);
    match b.get(*pos).copied() {
        Some(b'"') => {
            parse_str(b, pos)?;
            Ok(())
        }
        Some(b'{') => {
            *pos += 1;
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(());
            }
            loop {
                skip_ws(b, pos);
                parse_str(b, pos)?;
                skip_ws(b, pos);
                if b.get(*pos) != Some(&b':') {
                    return Err("expected ':'".into());
                }
                *pos += 1;
                skip_value(b, pos)?;
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(());
                    }
                    _ => return Err("malformed nested object".into()),
                }
            }
        }
        Some(b'[') => {
            *pos += 1;
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(());
            }
            loop {
                skip_value(b, pos)?;
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        return Ok(());
                    }
                    _ => return Err("malformed array".into()),
                }
            }
        }
        Some(b't') if b[*pos..].starts_with(b"true") => {
            *pos += 4;
            Ok(())
        }
        Some(b'f') if b[*pos..].starts_with(b"false") => {
            *pos += 5;
            Ok(())
        }
        Some(b'n') if b[*pos..].starts_with(b"null") => {
            *pos += 4;
            Ok(())
        }
        Some(b'-' | b'0'..=b'9') => {
            if b[*pos] == b'-' {
                *pos += 1;
            }
            let start = *pos;
            while *pos < b.len() && matches!(b[*pos], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                *pos += 1;
            }
            if *pos == start {
                return Err("invalid number".into());
            }
            Ok(())
        }
        _ => Err("unexpected token in JSON value".into()),
    }
}
