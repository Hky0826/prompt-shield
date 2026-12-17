# `prompt-shield` Architecture

```mermaid
flowchart LR
    User["Untrusted Prompt"] --> Norm["Unicode Zero-Width & Leetspeak Normalizer + Base64 Decoder"]
    Norm --> Firewall["Injection & Jailbreak Risk Scorer"]
    Firewall -->|Risk >= Threshold| Block403["403 Forbidden (Blocked)"]
    Firewall -->|Safe| Vault["Reversible PII Vault (Luhn Card, SSN, Email, IPv4, Secrets)"]
    Vault --> LLM["Upstream LLM (Receives <PII:...> Tokens + Canary)"]
    LLM --> Canary["Canary Leak Trap"]
    Canary -->|Canary Detected| Leak403["403 Forbidden (System Prompt Leak)"]
    Canary -->|Clean| Repair["JSON Extractor, Delimiter Balancer & Key Validator"]
    Repair --> Rehydrate["Policy-Controlled PII Rehydration"]
```

## Design Highlights

1. **Zero-Dependency Sub-Millisecond Inspection:** Pure-Rust string normalization, base64 decoding, Luhn checksum verification, and JSON validation keep per-request guardrail overhead in the microsecond range.
2. **Evasion-Resistant Normalization:** Strips invisible zero-width Unicode characters, reverses leetspeak substitutions, and decodes embedded base64 payloads before scoring injection signatures.
3. **Selective PII Rehydration:** Maps outbound secrets/PII into deterministic `<PII:TYPE_N>` placeholders; restores low-risk fields (e.g., emails) in responses while leaving high-risk secrets (cards, SSNs, API keys) masked by default.
