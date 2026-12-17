# prompt-shield

A zero-dependency, **sub-millisecond AI Guardrails Firewall & Reversible PII Vault** in Rust providing evasion-resistant prompt-injection detection, canary leak traps, Luhn-validated PII tokenization/rehydration, deterministic JSON repair, and an HTTP guardrail proxy.

## Key Engineering Highlights

- **Evasion-Resistant Injection Firewall (`src/injection.rs`):** Strips invisible zero-width/bidi Unicode characters, reverses leetspeak substitutions, decodes embedded Base64 payloads, and scores instruction-override, role-spoof, and data-exfiltration patterns.
- **Canary Token Leak Trap:** Generates deterministic `CANARY_<HEX>` tokens for system prompts and catches 100% of prompt-extraction leaks in outbound responses.
- **Reversible PII Vault (`src/pii.rs`):** Tokenizes emails, IPv4 addresses, SSNs, API keys (`sk-proj-...`, `sk-ant-...`, `ghp_...`, `AKIA...`), and **Luhn-validated** credit cards into `<PII:TYPE_N>` placeholders, with policy-controlled response rehydration (e.g., restoring emails while keeping cards/SSNs/API keys masked).
- **JSON Output Repair & Validator (`src/schema_repair.rs`):** Extracts JSON from markdown fences/prose, balances unclosed braces/brackets/quotes, strips trailing commas, and verifies required top-level keys.
- **HTTP Guardrail Proxy (`src/proxy.rs`):** Concurrent `TcpListener` server exposing `/v1/guard/request`, `/v1/guard/response`, `/stats`, and `/health`.

## Measured Benchmark & Tests (`cargo test` & `bench --n 5000`)

- `cargo test`: **5 passed, 0 failed** (Unicode/leetspeak/Base64 injections, canary leak detection, Luhn + selective PII rehydration, JSON repair, HTTP endpoints).
- `cargo run --release -- bench --n 5000` (simultaneous injection scan + PII vault tokenization):
  - **Throughput:** `220,661 req/sec` (`22.66 ms` for 5,000 requests)
  - **Latency:** `p50 = 4.30 µs`, `p99 = 10.10 µs`

## Quickstart

```bash
cargo test
cargo run --release -- demo
cargo run --release -- bench --n 5000
cargo run --release -- serve --addr 127.0.0.1:8088
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the guardrail pipeline diagram.
