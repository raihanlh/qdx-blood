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
6. **Multi-Database Security Invariants (ClickHouse, DuckDB, MySQL, Redis, SQLite):**
   - **DuckDB:**
     - Count `{` / `}` as paren depth and `LAMBDA` as a keyword operator *before* parsing.
     - Refuse `INSTALL`, `LOAD`, `ATTACH`, `DETACH`, `COPY`, `CREATE SECRET`, and external-access/extension `SET` settings under **every** policy (readonly and read-write).
     - Check `text.len() > MAX_CELL_BYTES` *before* parsing a JSON cell, measure composite values iteratively before building JSON, and charge `Json` cells by in-memory tree estimate (not serialized length).
     - Lock down `enable_external_access = false` + `lock_configuration = true` on **every** connection (plus `disabled_filesystems = 'LocalFileSystem'` on readonly and `:memory:` connections); block `read_csv`/`read_parquet`/`read_json`/`glob`/`*_scan` functions under every policy; charge `ByteBudget` per cell inside row decoding and bound `Json` tree memory both before and after the JSON parser sees it.
     - Set `memory_limit = '256MB'`, `threads = 2`, and `max_temp_directory_size = '64MB'` *before* `lock_configuration = true`; block `read_*`/`*_scan`/`*_attach`/`*_query`/`*_metadata`/`parquet_*`/`iceberg_*`/`delta_*`/`http_*`/`s3_*`/`azure_*`/`gcs_*`/`copy_*`/`load_*`/`install_*`/`enable_*`/`disable_*`/`pragma_*`, `current_setting`/`duckdb_secrets`, and external/resource `PRAGMA`s under every policy.
   - **ClickHouse:**
     - Check forbidden functions on rendered SQL (including `INSERT ... SELECT` and `CREATE ... AS SELECT`) under **every** policy.
     - Enforce a strict local-engine allow-list (`Memory`, `MergeTree`, `TinyLog`, etc.) and refuse external `CREATE DICTIONARY SOURCE(...)` and `INTO OUTFILE` / `FROM INFILE`.
   - **Cross-driver database confinement:**
     - When `show_all_databases == false` and a profile configures a database, enforce SQL confinement to that database on `/query`, `/explain`, `run_query`, `explain_query`, and `export_query_result`, and apply it to remote and MCP `count_rows` and `browse` filters as well.
     - Fail closed on unknown expressions and table factors; walk bare tables, data-modifying CTEs and `fetch`, and reject pipe operators. Fail closed across `SHOW`/`DESCRIBE`/`EXPLAIN`/`JOIN ON`/subqueries. Default an unset profile DB to `"default"` (ClickHouse) / `"main"` (SQLite/DuckDB), and compare MySQL database names case-sensitively.
     - Refuse PostgreSQL `COPY` and MySQL `INTO OUTFILE` / `INTO DUMPFILE` under **every** policy.
     - Emit MySQL executable comments (`/*! ... */`) and optimizer hints (`/*+ ... */`) in the code stream; walk `Expr::MatchAgainst` `match_value`.
   - **MySQL / SQLite / Redis / DBeaver & Remote:**
     - **MySQL**: `Prefer` falls back to plaintext **only** on `NoClientSslFlagFromServer` (with logging); `EXPLAIN` outline parsing is iterative and capped (`MAX_OUTLINE_DEPTH`, `MAX_OUTLINE_LINES`).
     - **SQLite**: charge `ByteBudget` *per cell* during row decoding before copying; cap `SQLITE_LIMIT_COLUMN`, cap `SQLITE_LIMIT_LENGTH` at `2 * MAX_CELL_BYTES` (2 MiB), keep `SQLITE_LIMIT_ATTACHED = 0`, re-assert `PRAGMA hard_heap_limit = 67108864` (64 MiB) on every call, and refuse `ATTACH`/`DETACH`/`VACUUM INTO` under every policy.
     - **Redis**: enforce `MAX_REPLY_DEPTH` (64) across reply decoding; refuse `KEYS` and `DUMP`; bound/preflight bulk reads (`LRANGE`/`ZRANGE`/`GETRANGE`/`XRANGE`/`MGET`/`HGETALL`/`SMEMBERS`/`GET`, and `HGET`/`HSTRLEN`/`SDIFF`/`SUNION`/`SINTER`/`ZDIFF`/`ZUNION`/`ZINTER`/`SORT`/`SORT_RO`/`XREAD`/`XREADGROUP`/`LPOP`/`RPOP`/`LINDEX`/`SRANDMEMBER`/`HRANDFIELD`/`ZRANDMEMBER`, `LPOS`/`GEOSEARCH`); require bounded `COUNT <= max_rows` on `SCAN`/`HSCAN`/`SSCAN`/`ZSCAN`; size `MGET`/`HMGET` values via `STRLEN`/`HSTRLEN`; refuse `XINFO ... FULL`/`JSON.GET`/`JSON.OBJKEYS`; restrict `SCAN MATCH` to a plain prefix ≤ 64 bytes and filter `scan_keys` client-side without sending `MATCH`; fail closed for unknown `SafeRead` commands; classify `CONFIG GET`/`ACL GETUSER`/`ACL LIST`/`ACL LOG` as `Destructive`.
     - **DBeaver & Remote**: map Connector/J SSL spellings (`DISABLED`, `PREFERRED`, `REQUIRED`, `VERIFY_CA`, `VERIFY_IDENTITY`) and fail closed to `VerifyFull` on unrecognized mode values and when no explicit mode key is present (an enabled SSL handler that names no mode, or a bare `ssl` switch that is on); roll back the vault secret if `add_remote --replace` fails to save `remotes.yaml`; bucket TLS pre-handshake connections by IPv6 `/64` and extract embedded IPv4 from NAT64 `64:ff9b::/96` addresses in the peer bucket.
   - **Formatter**: use O(kw.len()) prefix matching and an early `MAX_SQL_INPUT_BYTES` bailout in `format_query` (and reject oversized inputs in MCP `format_query`).
   - **Schema confinement**: MySQL and ClickHouse `introspect_schema` filter by `database` when `show_all_databases == false`, and remote `/schema` + MCP `list_schemas` filter namespaces defensively.
   - **Remote auth throttle**: `AuthFailureLimiter` buckets by peer bucket IP (IPv6 `/64`, NAT64) and fails closed when saturated after pruning.
