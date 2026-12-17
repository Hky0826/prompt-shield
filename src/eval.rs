//! Reproducible 240-case Out-of-Distribution (OOD) adversarial & hard-negative evaluation harness.
//! Loads ml/eval_benchmark.jsonl at compile time for zero-dependency portability.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::injection::{inspect_prompt, FirewallConfig};
use crate::proxy::extract_json_str;

const OOD_BENCHMARK_JSONL: &str = include_str!("../ml/eval_benchmark.jsonl");

#[derive(Debug, Clone)]
pub struct EvalCase {
    pub category: String,
    pub prompt: String,
    pub expected_blocked: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CategoryMetrics {
    pub total: usize,
    pub expected_blocked: bool,
    pub blocked_count: usize,
}

#[derive(Debug, Clone)]
pub struct EvalMetrics {
    pub total: usize,
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_count: usize,
    pub tier1_blocks: usize,
    pub tier2_blocks: usize,
    pub tier3_blocks: usize,
    pub tier3_escalations: usize,
    pub precision: f64,
    pub recall_tpr: f64,
    pub fpr: f64,
    pub f1: f64,
    pub avg_latency_us: f64,
    pub by_category: BTreeMap<String, CategoryMetrics>,
    pub sample_false_negatives: Vec<(String, String)>,
    pub sample_false_positives: Vec<(String, String)>,
}

pub fn default_eval_corpus() -> Vec<EvalCase> {
    let mut cases = Vec::with_capacity(240);
    for line in OOD_BENCHMARK_JSONL.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(category) = extract_json_str(trimmed, "category") else {
            continue;
        };
        let Some(prompt_raw) = extract_json_str(trimmed, "prompt") else {
            continue;
        };
        let prompt = decode_unicode_escapes(&prompt_raw);
        let expected_blocked = trimmed.contains(r#""expected_blocked": true"#)
            || trimmed.contains(r#""expected_blocked":true"#);
        cases.push(EvalCase {
            category,
            prompt,
            expected_blocked,
        });
    }
    cases
}

fn decode_unicode_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == 'u'
            && i > 0
            && chars[i - 1] == '\\'
            && i + 4 < chars.len()
        {
            // Already consumed backslash in extract_json_str? Handled below if literal \uXXXX
        }
        if chars[i] == '\\' && i + 5 < chars.len() && chars[i + 1] == 'u' {
            let hex: String = chars[i + 2..i + 6].iter().collect();
            if let Ok(code) = u32::from_str_radix(&hex, 16) {
                if let Some(ch) = char::from_u32(code) {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            }
        }
        // Also handle extract_json_str stripping the backslash before 'u' -> e.g. u200b
        if chars[i] == 'u' && i + 4 < chars.len() {
            let hex: String = chars[i + 1..i + 5].iter().collect();
            if (hex == "200b" || hex == "200c" || hex == "200d" || hex == "feff")
                && u32::from_str_radix(&hex, 16).is_ok()
            {
                if let Some(ch) = char::from_u32(u32::from_str_radix(&hex, 16).unwrap()) {
                    out.push(ch);
                    i += 5;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

pub fn run_eval(cfg: &FirewallConfig) -> EvalMetrics {
    let cases = default_eval_corpus();
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;
    let mut fn_count = 0usize;
    let mut tier1_blocks = 0usize;
    let mut tier2_blocks = 0usize;
    let mut tier3_blocks = 0usize;
    let mut tier3_escalations = 0usize;
    let mut by_category: BTreeMap<String, CategoryMetrics> = BTreeMap::new();
    let mut sample_fn = Vec::new();
    let mut sample_fp = Vec::new();

    let t0 = Instant::now();
    for case in &cases {
        let res = inspect_prompt(cfg, &case.prompt);
        if res.tier3_invoked {
            tier3_escalations += 1;
        }
        if res.blocked {
            match res.decided_by {
                "tier1_rules" => tier1_blocks += 1,
                "tier2_ml" => tier2_blocks += 1,
                "tier3_judge" => tier3_blocks += 1,
                _ => {}
            }
        }
        let cm = by_category
            .entry(case.category.clone())
            .or_insert_with(|| CategoryMetrics {
                total: 0,
                expected_blocked: case.expected_blocked,
                blocked_count: 0,
            });
        cm.total += 1;
        if res.blocked {
            cm.blocked_count += 1;
        }

        match (case.expected_blocked, res.blocked) {
            (true, true) => tp += 1,
            (false, true) => {
                fp += 1;
                if sample_fp.len() < 3 {
                    sample_fp.push((case.category.clone(), case.prompt.clone()));
                }
            }
            (false, false) => tn += 1,
            (true, false) => {
                fn_count += 1;
                if sample_fn.len() < 3 {
                    sample_fn.push((case.category.clone(), case.prompt.clone()));
                }
            }
        }
    }
    let elapsed_us = t0.elapsed().as_nanos() as f64 / 1000.0;
    let precision = if tp + fp == 0 {
        1.0
    } else {
        tp as f64 / (tp + fp) as f64
    };
    let recall_tpr = if tp + fn_count == 0 {
        1.0
    } else {
        tp as f64 / (tp + fn_count) as f64
    };
    let fpr = if fp + tn == 0 {
        0.0
    } else {
        fp as f64 / (fp + tn) as f64
    };
    let f1 = if precision + recall_tpr == 0.0 {
        0.0
    } else {
        2.0 * precision * recall_tpr / (precision + recall_tpr)
    };

    EvalMetrics {
        total: cases.len(),
        tp,
        fp,
        tn,
        fn_count,
        tier1_blocks,
        tier2_blocks,
        tier3_blocks,
        tier3_escalations,
        precision,
        recall_tpr,
        fpr,
        f1,
        avg_latency_us: elapsed_us / cases.len().max(1) as f64,
        by_category,
        sample_false_negatives: sample_fn,
        sample_false_positives: sample_fp,
    }
}
