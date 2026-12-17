# `prompt-shield` Architecture

```mermaid
flowchart LR
    User["Client / Web Playground (GET /)"] -->|POST /v1/proxy/chat or /v1/guard/request| Norm["Normalizer (Zero-Width, Leetspeak, URL %XX, HTML Comments, Spaced-Letters, Base64)"]
    Norm --> Firewall["Injection & Indirect RAG Firewall"]
    Firewall -->|Risk >= Threshold| Block403["403 Forbidden + Risk Triggers"]
    Firewall -->|Safe| SessionVault["TTL SessionVaultStore (RwLock HashMap<session_id, PiiVault>)"]
    SessionVault -->|Sanitized Prompt + Canary| Upstream["Upstream HTTP LLM or Built-in Mock Mode"]
    Upstream --> Canary["Canary Leak Trap"]
    Canary -->|Canary Detected| Leak403["403 Forbidden (System Prompt Leak)"]
    Canary -->|Clean| Repair["JSON Extractor, Delimiter Balancer & Required-Keys Validator (422 on failure)"]
    Repair --> Rehydrate["Policy-Controlled PII Rehydration"]
    Rehydrate --> User
```

## Design Highlights

1. **Zero-Dependency Sub-Millisecond Inspection:** Pure-Rust string normalization, percent-decoding, Base64 decoding, Luhn checksum verification, and JSON validation execute in single-digit microseconds.
2. **Evasion-Resistant Normalization:** Strips invisible zero-width/bidi Unicode characters and HTML comments (`<!-- -->`), reverses leetspeak substitutions, URL-decodes `%XX` escapes, collapses spaced-letter obfuscation (`i g n o r e`), and inspects decoded Base64 payloads.
3. **Stateful TTL Session Vault & End-to-End Proxy:** `SessionVaultStore` persists per-session `<PII:TYPE_N>` mappings across HTTP turns (`/v1/guard/request` -> `/v1/guard/response` and `/v1/proxy/chat`) with automatic TTL eviction, restoring low-risk fields (e.g., emails) while keeping cards, SSNs, and API keys masked by default.
