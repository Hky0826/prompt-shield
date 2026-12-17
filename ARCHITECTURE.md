# `prompt-shield` Architecture

```mermaid
flowchart LR
    User["Client / Web Playground (GET /)"] --> T1["Tier 1: Normalizer + Signature Rules"]
    T1 -->|Blocked| Block403["403 Forbidden (decided_by=tier1_rules)"]
    T1 -->|Pass| T2{"Tier 2 Enabled? (Rust ML Classifier)"}
    T2 -->|p >= 0.65| Block403M["403 Forbidden (decided_by=tier2_ml)"]
    T2 -->|0.30 <= p < 0.65| T3{"Tier 3 Enabled? (External LLM / Centroid Judge)"}
    T3 -->|BLOCK| Block403J["403 Forbidden (decided_by=tier3_judge)"]
    T2 -->|Safe or Off| Vault["TTL SessionVaultStore"]
    T3 -->|ALLOW or Off| Vault
    Vault -->|Sanitized Prompt + Canary| Upstream["Upstream HTTP LLM or --mock"]
    Upstream --> Canary["Canary Leak Trap (403)"]
    Canary --> Repair["JSON Repair & required_keys Validator (422)"]
    Repair --> Rehydrate["Policy-Controlled PII Rehydration"]
    Rehydrate --> User
```

## Design Trade-offs

1. **Zero-Dependency Embedded ML Inference (`src/tier2_ml.rs`):** Instead of shipping a Python sidecar or ONNX runtime (which adds hundreds of MB and millisecond IPC latency), `ml/train_tier2.py` trains an L2-regularized Logistic Regression model over 2,048-dim FNV-1a hashed word unigrams, word bigrams, and character 3–4 grams, and exports the float32 weights directly into Rust (`src/tier2_weights.rs`). Inference adds only `~2.5 µs` while lifting recall on unseen paraphrases from `66.7%` to `100.0%`.
2. **Cost-Optimal Gray-Zone Escalation (`src/tier3_judge.rs`):** Tier 3 is disabled by default and, when toggled on, only fires when Tier 2's probability lands in `[0.30, 0.65)`. Confident attacks and confident benign prompts never pay external LLM-judge latency or token costs.
3. **Stateful TTL Session PII Vault (`src/pii.rs`):** `SessionVaultStore` preserves `<PII:TYPE_N>` mappings across HTTP turns with automatic TTL eviction and selective `RehydratePolicy`.
