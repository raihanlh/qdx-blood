# AGENTS.md — `qdx-blood` Rules

This repository is a Blood 0.0.21 rewrite of `../qdx` (READ-ONLY reference — never modify `../qdx`).

## Workflow
1. Always read `BLOOD_REFERENCE.md` before writing Blood code.
2. When unsure about a `std` or `pkg` signature, run `rg -i '<name>' ~/.blood/toolchains/v0.0.21/share/skill/std.sig` (or `pkg.sig`) or `blood guide <topic>`.
3. Always run `blood --json check && blood test` before finishing any task and fix every error.
4. Keep dependencies minimal: implement only the exact subsets `qdx` actually uses.
5. Never touch `../qdx`.

## Mandatory Security Invariants (Ported from `qdx/AGENTS.md`)
1. **SQL Parsing & Read-Only Enforcement:**
   - Validate the exact rendered SQL string that gets executed (re-parse and assert AST equality).
   - Fail closed on backslash-quote lexing differentials (`backslash_escapes = true` vs `false`) and invalid dollar-quote tags (reject `$` inside tags).
   - Bound input bytes (`MAX_SQL_INPUT_BYTES`), nesting depth, and all operator/keyword-operator counts *before* parsing.
   - Readonly function allow-list matches only unqualified or `pg_catalog.`-qualified names.
   - Recursively inspect every nested subquery, derived table, CTE, and `SELECT ... INTO`.
2. **MongoDB Query & Pipeline Enforcement:**
   - Run structural validation under BOTH readonly and write policies (recursively into `$lookup`, `$unionWith`, `$facet`).
   - Block cross-database `$out`, `$merge`, `$bulkWrite`, `$lookup`, `$unionWith`, `$graphLookup`; refuse `$bulkWrite` in readonly mode.
   - Cap input bytes (`MAX_MONGO_INPUT_BYTES`) before JSON parsing; fail closed on invalid/unknown commands.
   - Validate `/explain` whenever `analyze = true`. Always pass server-side `maxTimeMS`.
3. **PostgreSQL Driver & Bounds:**
   - Re-assert `SET LOCAL statement_timeout` before every write-batch statement.
   - Never recycle timed-out pooled connections (best-effort cancel + evict).
   - Truncate DB error fields on valid UTF-8 boundaries before formatting.
   - Cap decoded cells (`MAX_CELL_BYTES = 1 MiB`) and aggregate batch result bytes (`MAX_RESULT_BYTES = 16 MiB`).
4. **Secrets, Vault, Manifests & Export:**
   - Bind on-disk `secret_key` references to their canonical key (e.g. `remote:<name>:api_key`).
   - Restrict `api_key_env` strictly to `QDX_REMOTE_[A-Z0-9_]+`.
   - Redact all PG/Mongo secret query params in `sanitize_uri` (case-insensitive, percent-decoded).
   - Emit PG `E'...'` syntax when exported SQL strings contain `\`.
   - Enforce `0700` dirs / `0600` files, wrap secrets in `SecretString` (redacted display + zeroize on drop).
5. **Remote API, TLS & MCP Transport:**
   - Throttle failed auth *before* key verification.
   - Cap pre-auth connections by IPv4 / IPv6 `/64` prefix, plus idle and hard max connection lifetimes.
   - Normalize namespaces and pass only normalized values downstream.
   - Refuse plaintext `http://` bearer-token transmission without explicit opt-in (`insecure_skip_verify` / `--allow-insecure-http`).
   - Check MCP daemon liveness, cap stale key cache age, and bound MCP `:param` expansion.
   - Use `std.SecureMap` for maps keyed by untrusted input.
