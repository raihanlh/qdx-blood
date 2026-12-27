# AGENTS.md — `qdx-blood` Rules

This repository is a Blood 0.0.21 rewrite of `../qdx` (READ-ONLY reference — never modify `../qdx`).

## Workflow
1. Always read `BLOOD_REFERENCE.md` before writing Blood code.
2. When unsure about a `std` or `pkg` signature, run `rg -i '<name>' ~/.blood/toolchains/v0.0.21/share/skill/std.sig` (or `pkg.sig`) or `blood guide <topic>`.
3. Always run `blood --json check && blood test` before finishing any task and fix every error.
4. Keep dependencies minimal: implement only the exact subsets `qdx` actually uses.
5. Never touch `../qdx`.
6. When rebuilding/reinstalling `~/.local/bin/qdx-blood` on macOS, always use `./scripts/install-local.sh` (never overwrite it with an unsigned/ad-hoc `blood build` output). It signs with `qdx-local` / `--identifier com.qdx.blood` (override via `QDX_CODESIGN_IDENTITY`) so the login Keychain ACL survives rebuilds without re-prompting.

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
     - Enforce `CLICKHOUSE_ALLOWED_ENGINES` **fail-closed** on `ENGINE = ...` wherever it is written, and on the engine a `CREATE` / `ATTACH` names without its `=` (`CREATE TABLE t (...) ENGINE Distributed(...)`, `ATTACH TABLE t ENGINE Kafka`). Read the engine off the **tokens**, never off the bytes outside literals: an engine that is quoted (`"Distributed"`, `` `MaterializedPostgreSQL` ``), a string literal, a parenthesised group, a number, or missing altogether is refused as not a bare identifier, never waved through as an unreadable hole. A keyword-named bare engine (`Null`) is still bare; a column called `engine` behind a `BY`, a comma or a `(` of a DDL statement is no clause.
   - **PostgreSQL write-policy host guards:** under **every** policy (readonly and read-write), on the rendered statement (`ensure_statement_stays_home`), refuse `COPY`; the foreign-data-wrapper DDL (`CREATE FOREIGN DATA WRAPPER`, `CREATE SERVER`, `CREATE USER MAPPING`, `CREATE FOREIGN TABLE`, `IMPORT FOREIGN SCHEMA`); and every call of `dblink`, `dblink_*`, any `*_fdw_*` helper, or a host-file function (`pg_read_file`, `pg_read_binary_file`, `pg_stat_file`, `pg_ls_dir`, `pg_ls_logdir`, `pg_ls_waldir`, `pg_ls_tmpdir`, `pg_ls_archive_statusdir`, `lo_import`, `lo_export`, `pg_execute_server_program`), matched on the lowercased leaf name, quoted or `pg_catalog.`-qualified alike.
   - **Cross-driver database confinement:**
     - When `show_all_databases == false` and a profile configures a database, enforce SQL confinement to that database on `/query`, `/explain`, `run_query`, `explain_query`, and `export_query_result`, and apply it to remote and MCP `count_rows` and `browse` filters as well (a browse `order_by` too, each through a `SELECT 1 FROM _qdx_probe ...` probe).
     - Fail closed on unknown expressions and table factors; walk bare tables, data-modifying CTEs and `fetch`, and reject pipe operators. Fail closed across `SHOW`/`DESCRIBE`/`EXPLAIN`/`JOIN ON`/subqueries. Default an unset profile DB to `"default"` (ClickHouse) / `"main"` (SQLite/DuckDB), and compare MySQL database names case-sensitively.
     - Walk the `SELECT` clauses around the `FROM`: `DISTINCT ON (...)` and `TOP (...)` before it, and `START WITH` / `CONNECT BY`, `CLUSTER BY`, `DISTRIBUTE BY`, `SORT BY`, `WINDOW` / `NAMED WINDOW`, `QUALIFY`, `ORDER BY` behind it, so a subquery in any of them is confined like any other. The two-word clauses end a `FROM` clause only together with their second word, so a table named `sort`, `start` or `cluster` cannot end the table list before an `otherdb.table` that follows it.
     - Walk the new name of `ALTER TABLE ... RENAME [TO|AS] name` and the bare `RENAME name` MySQL accepts: a table cannot be renamed into another database. `RENAME COLUMN/KEY/INDEX/CONSTRAINT/PARTITION` names a part of the table and is left alone.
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
   - **Redis (Run 13)**: check `MEMORY USAGE` bytes (`<= MAX_RESULT_BYTES`) before collection reads (`LRANGE`/`ZRANGE`/`XRANGE`/`HSCAN`/`SSCAN`/`ZSCAN`/`LPOP`/`RPOP`/`SRANDMEMBER`/`HRANDFIELD`/`ZRANDMEMBER`/`LINDEX`/`SORT`/`XREAD`/`XREADGROUP`, plus `HGETALL`/`SMEMBERS`/`SDIFF`/`SUNION`/`SINTER`/`ZDIFF`/`ZUNION`/`ZINTER`); skip collection previews larger than `MAX_CELL_BYTES` in `describe_chunk`, and chunk `browse_object` reads so `MAX_RESULT_BYTES` stops further pipelines; guard `shape_reply` against zero-argument `MGET`/`HMGET`/`SMISMEMBER`.

7. **Eight-Driver Surfaces (CLI, MCP, Remote):**
   - **CLI (`qdx_cli`)**: `--driver` takes every driver by each of its names (`postgres`/`postgresql`/`pg`, `mongo`/`mongodb`, `redis`/`valkey`/`dragonfly`, `sqlite`/`sqlite3`, `clickhouse`/`ch`, `mysql`, `mariadb`/`maria`, `duckdb`/`duck`), in any letter case, and the help text names all eight; the root's registry, not the command line, says whether a connection can be opened. `qdx query --explain` shows the plan instead of running, `--analyze` runs it for the plan and is a usage error on its own, and is refused on a readonly profile before a connection is opened. `qdx serve healthcheck` probes a `/healthz` URL (`--url`, `--ca-cert`, `--insecure-skip-verify`, `--timeout-ms`) and sends no key. `api-keys list`/`create`, `remotes list`/`sync` take `--format yaml` (a block-style document, strings quoted where YAML would read them as something else). `remotes add --api-key-env` is held to `QDX_REMOTE_[A-Z0-9_]+` at parse time; `remotes test|import|export` are read, and an import spells out every destination and the credential it will be presented with.
   - **MCP (`qdx_mcp`)**: every driver's text is judged by its own rules (`validate_sql_statements_for_driver` for the SQL dialects, `parse_and_validate_mongo_command`, `parse_and_validate_redis_commands`) and none is refused for want of a driver. When `show_all_databases == false`, `ensure_sql_confined` runs on `run_query`, `explain_query`, `export_query_result` (after the `:param` bindings are rendered) and on the `count_rows` filter through a probe query; `list_schemas` keeps only the database namespace the profile is bound to (`confine_schema_tree`, a second line of defence behind the driver). `format_query` takes every driver by its names and rejects an input over `MAX_SQL_INPUT_BYTES` before formatting anything.
   - **Remote (`qdx_remote`)**: every driver's text is judged by its own rules; `ensure_sql_confined` runs on `/query` and `/explain` (whether or not `analyze` runs the statement) and `ensure_filter_confined` on a browse's `filter` and `order_by`; `/schema` keeps only the profile's database namespace. `peer_bucket` buckets an IPv6 address by its `/64`, an IPv4-mapped address by its IPv4, and an address in the NAT64 well-known prefix `64:ff9b::/96` by the IPv4 embedded in it, and the throttle is keyed on that bucket. `AuthFailureTracker` **fails closed** when it is saturated: an address with no failures of its own is throttled while the table is full of addresses that failed inside the window, `record_failure` reports such an address as throttled, and only windows still open count, so the table recovers as the failures grow old.
