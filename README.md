# prompt-shield

A zero-dependency, **sub-millisecond AI Guardrails Proxy, Evasion-Hardened Prompt-Injection Firewall & Stateful Reversible PII Vault** in Rust.

## Key Engineering Highlights

- **Evasion-Resistant Injection Firewall (`src/injection.rs`):** Strips invisible zero-width/bidi Unicode characters and HTML comments (`<!-- -->`), reverses leetspeak, URL-decodes `%XX` escapes, collapses spaced-letter obfuscation (`i g n o r e`), decodes embedded Base64 payloads, and catches indirect RAG injections plus `CANARY_<HEX>` prompt-extraction leaks.
- **Stateful TTL Session PII Vault (`src/pii.rs`):** Thread-safe `SessionVaultStore` tokenizes emails, IPv4 addresses, SSNs, API keys (`sk-proj-...`, `sk-ant-...`, `ghp_...`, `AKIA...`), and **Luhn-validated** credit cards into `<PII:TYPE_N>` placeholders across HTTP turns, with policy-controlled response rehydration (`RehydratePolicy`).
- **JSON Output Repair & Required-Keys Validator (`src/schema_repair.rs`):** Extracts JSON from markdown fences/prose, balances unclosed delimiters, strips trailing commas, and returns `422 Unprocessable Entity` if `required_keys` are missing.
- **End-to-End HTTP Guardrail Proxy & Web Playground (`src/proxy.rs`):** Exposes `/v1/proxy/chat` (forwarding to `PROMPT_SHIELD_UPSTREAM_URL` or built-in `--mock` responder), `/v1/guard/request`, `/v1/guard/response`, `/stats`, `/health`, and an interactive Guardrails Playground UI at `/`.

## Measured Benchmark & Tests (`cargo test --verbose` & `bench --n 5000`)

- `cargo test --verbose`: **7 passed, 0 failed** in `0.06s` (Unicode/Base64/URL/spaced-letter/RAG injections, canary trap, Luhn + selective rehydration, session TTL eviction, JSON repair + `422` schema enforcement, stateful HTTP guard endpoints, and end-to-end `/v1/proxy/chat` with live mock upstream).
- `cargo run --release -- bench --n 5000`:
  - **Core Firewall + PII Vault:** `148,841 req/sec` (`33.59 ms` for 5,000 requests), `p50 = 6.30 us`, `p99 = 11.00 us`
  - **End-to-End Stateful `/v1/proxy/chat`:** `32,602 req/sec` (`153.37 ms` for 5,000 full proxy cycles)

## Quickstart

```bash
# Run unit & integration tests
cargo test --verbose

# Run guardrails & stateful proxy demo
cargo run --release -- demo

# Run core + /v1/proxy/chat throughput benchmark
cargo run --release -- bench --n 5000

# Start HTTP proxy + Guardrails Web Playground (mock LLM mode)
cargo run --release -- serve --addr 127.0.0.1:8088 --mock
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full pipeline diagram.
