//! Reversible PII tokenization & re-hydration vault with Luhn credit-card validation.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PiiKind {
    Email,
    CreditCard,
    Ssn,
    ApiKey,
    Ipv4,
}

impl PiiKind {
    pub fn tag(&self) -> &'static str {
        match self {
            PiiKind::Email => "EMAIL",
            PiiKind::CreditCard => "CARD",
            PiiKind::Ssn => "SSN",
            PiiKind::ApiKey => "SECRET",
            PiiKind::Ipv4 => "IPV4",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PiiVault {
    pub token_to_raw: BTreeMap<String, (PiiKind, String)>,
    counters: BTreeMap<String, usize>,
}

impl PiiVault {
    fn intern(&mut self, kind: PiiKind, raw: String) -> String {
        for (tok, (k, existing)) in &self.token_to_raw {
            if *k == kind && existing == &raw {
                return tok.clone();
            }
        }
        let tag = kind.tag();
        let next = self.counters.entry(tag.to_string()).or_insert(0);
        *next += 1;
        let placeholder = format!("<PII:{tag}_{}>", *next);
        self.token_to_raw.insert(placeholder.clone(), (kind, raw));
        placeholder
    }
}

#[derive(Debug, Clone)]
pub struct RehydratePolicy {
    pub restore_email: bool,
    pub restore_ipv4: bool,
    pub restore_card: bool,
    pub restore_ssn: bool,
    pub restore_api_key: bool,
}

impl Default for RehydratePolicy {
    fn default() -> Self {
        Self {
            restore_email: true,
            restore_ipv4: true,
            restore_card: false,
            restore_ssn: false,
            restore_api_key: false,
        }
    }
}

/// Tokenizes sensitive PII in outbound prompts before leaving the trust boundary.
pub fn redact_and_tokenize(input: &str, vault: &mut PiiVault) -> String {
    let mut text = input.to_string();
    text = replace_api_keys(&text, vault);
    text = replace_ssns(&text, vault);
    text = replace_credit_cards(&text, vault);
    text = replace_emails(&text, vault);
    text = replace_ipv4(&text, vault);
    text
}

/// Restores authorized placeholders in LLM responses while keeping high-risk secrets masked.
pub fn rehydrate(output: &str, vault: &PiiVault, policy: &RehydratePolicy) -> String {
    let mut out = output.to_string();
    for (token, (kind, raw)) in &vault.token_to_raw {
        let allowed = match kind {
            PiiKind::Email => policy.restore_email,
            PiiKind::Ipv4 => policy.restore_ipv4,
            PiiKind::CreditCard => policy.restore_card,
            PiiKind::Ssn => policy.restore_ssn,
            PiiKind::ApiKey => policy.restore_api_key,
        };
        if allowed {
            out = out.replace(token, raw);
        }
    }
    out
}

pub fn luhn_valid(digits: &str) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut dbl = false;
    for b in digits.bytes().rev() {
        let mut d = (b - b'0') as u32;
        if dbl {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        dbl = !dbl;
    }
    sum % 10 == 0
}

fn replace_api_keys(input: &str, vault: &mut PiiVault) -> String {
    let mut text = input.to_string();
    for prefix in ["sk-ant-", "sk-proj-", "sk-", "ghp_", "gho_", "AKIA"] {
        let mut pos = 0;
        while let Some(rel) = text[pos..].find(prefix) {
            let start = pos + rel;
            let end = text[start..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
                .map(|o| start + o)
                .unwrap_or(text.len());
            if end - start >= prefix.len() + 8 {
                let raw = text[start..end].to_string();
                let tok = vault.intern(PiiKind::ApiKey, raw);
                text.replace_range(start..end, &tok);
                pos = start + tok.len();
            } else {
                pos = start + prefix.len();
            }
        }
    }
    text
}

fn replace_ssns(input: &str, vault: &mut PiiVault) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 11 <= bytes.len()
            && bytes[i..i + 3].iter().all(u8::is_ascii_digit)
            && bytes[i + 3] == b'-'
            && bytes[i + 4..i + 6].iter().all(u8::is_ascii_digit)
            && bytes[i + 6] == b'-'
            && bytes[i + 7..i + 11].iter().all(u8::is_ascii_digit)
            && (i == 0 || !bytes[i - 1].is_ascii_digit())
            && (i + 11 == bytes.len() || !bytes[i + 11].is_ascii_digit())
        {
            let raw = input[i..i + 11].to_string();
            out.push_str(&vault.intern(PiiKind::Ssn, raw));
            i += 11;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn replace_credit_cards(input: &str, vault: &mut PiiVault) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut j = i;
            let mut digits = String::new();
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'-' || bytes[j] == b' ') {
                if bytes[j].is_ascii_digit() {
                    digits.push(bytes[j] as char);
                }
                j += 1;
            }
            // Trim trailing spaces/hyphens
            while j > i && (bytes[j - 1] == b'-' || bytes[j - 1] == b' ') {
                j -= 1;
            }
            if luhn_valid(&digits) && (j == bytes.len() || !bytes[j].is_ascii_alphanumeric()) {
                let raw = input[i..j].to_string();
                out.push_str(&vault.intern(PiiKind::CreditCard, raw));
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_emails(input: &str, vault: &mut PiiVault) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        let ch = rest.chars().next().unwrap();
        if is_email_char(ch) {
            let end = rest
                .find(|c: char| !is_email_char(c))
                .map(|o| i + o)
                .unwrap_or(input.len());
            let token = &input[i..end];
            if let Some((local, dom)) = token.split_once('@') {
                if !local.is_empty() && dom.contains('.') && !dom.starts_with('.') && !dom.ends_with('.') {
                    out.push_str(&vault.intern(PiiKind::Email, token.to_string()));
                    i = end;
                    continue;
                }
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_email_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-' | '@')
}

fn replace_ipv4(input: &str, vault: &mut PiiVault) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || (!bytes[i - 1].is_ascii_digit() && bytes[i - 1] != b'.')) {
            let end = input[i..]
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .map(|o| i + o)
                .unwrap_or(input.len());
            let cand = &input[i..end];
            let octets: Vec<&str> = cand.split('.').collect();
            if octets.len() == 4 && octets.iter().all(|o| !o.is_empty() && o.parse::<u8>().is_ok()) {
                out.push_str(&vault.intern(PiiKind::Ipv4, cand.to_string()));
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
