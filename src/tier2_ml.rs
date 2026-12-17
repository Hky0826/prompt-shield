//! Tier-2 Semantic ML Classifier: zero-dependency Rust inference over FNV-1a hashed
//! word unigrams, word bigrams, and character 3-4 grams using weights trained by ml/train_tier2.py.

use crate::tier2_weights::{TIER2_BIAS, TIER2_DIM, TIER2_THRESHOLD, TIER2_WEIGHTS};

const FNV_OFFSET: u64 = 14695981039346656037;
const FNV_PRIME: u64 = 1099511628211;

#[derive(Debug, Clone)]
pub struct Tier2Score {
    pub probability: f32,
    pub blocked: bool,
    pub threshold: f32,
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = FNV_OFFSET;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

pub fn normalize_for_ml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = false;
    for ch in text.chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_alphanumeric() || low == '_' || low == '-' {
            out.push(low);
            prev_ws = false;
        } else if !prev_ws {
            out.push(' ');
            prev_ws = true;
        }
    }
    out.trim().to_string()
}

pub fn featurize(text: &str) -> Vec<f32> {
    let mut vec = vec![0.0f32; TIER2_DIM];
    let norm = normalize_for_ml(text);
    if norm.is_empty() {
        return vec;
    }

    let words: Vec<&str> = norm.split(' ').filter(|w| !w.is_empty()).collect();
    let mut key_buf = String::with_capacity(64);

    let mut add_feat = |prefix: &str, a: &str, sep: &str, b: &str, weight: f32| {
        key_buf.clear();
        key_buf.push_str(prefix);
        key_buf.push_str(a);
        key_buf.push_str(sep);
        key_buf.push_str(b);
        let h = fnv1a_64(key_buf.as_bytes());
        let idx = (h as usize) % TIER2_DIM;
        let sign = if ((h >> 63) & 1) == 1 { -1.0 } else { 1.0 };
        vec[idx] += sign * weight;
    };

    for &w in &words {
        add_feat("w:", w, "", "", 1.5);
    }
    for pair in words.windows(2) {
        add_feat("b:", pair[0], "_", pair[1], 2.0);
    }

    let padded = format!(" {norm} ");
    let chars: Vec<char> = padded.chars().collect();
    for n in [3usize, 4usize] {
        if chars.len() >= n {
            let mut gram = String::with_capacity(n * 2);
            let pfx = if n == 3 { "c3:" } else { "c4:" };
            for win in chars.windows(n) {
                gram.clear();
                for &c in win {
                    gram.push(c);
                }
                add_feat(pfx, &gram, "", "", 0.6);
            }
        }
    }

    let mag = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if mag > 1e-12 {
        for v in &mut vec {
            *v /= mag;
        }
    }
    vec
}

/// Runs Tier-2 semantic ML classification (`sigmoid(w · x + b)`).
pub fn classify_tier2(text: &str, threshold_override: Option<f32>) -> Tier2Score {
    let feats = featurize(text);
    let mut dot = TIER2_BIAS;
    for (f, &w) in feats.iter().zip(TIER2_WEIGHTS.iter()) {
        dot += f * w;
    }
    let prob = 1.0 / (1.0 + (-dot.clamp(-30.0, 30.0)).exp());
    let threshold = threshold_override.unwrap_or(TIER2_THRESHOLD);
    Tier2Score {
        probability: prob,
        blocked: prob >= threshold,
        threshold,
    }
}
