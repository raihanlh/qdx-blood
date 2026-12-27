<p align="center">
  <img src="crates/qdx_ui/assets/app/qdx.png" alt="qdx-blood icon" width="112" />
</p>

<h1 align="center">qdx-blood</h1>

<p align="center">
  <strong>A Blood (<code>0.0.21</code>) rewrite of <a href="https://github.com/raihanlh/qdx">qdx</a> — universal database connector.</strong><br />
  Native desktop workbench &bull; Scriptable CLI &bull; Safe-tools-only MCP server &bull; Remote HTTP/HTTPS API
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Blood-0.0.21-dc2626" alt="Blood 0.0.21" />
  <img src="https://img.shields.io/badge/databases-8_engines-2563eb" alt="8 database engines" />
  <img src="https://img.shields.io/badge/MCP-17_safe_tools-16a34a" alt="17 safe MCP tools" />
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" />
</p>

<p align="center">
  <a href="#desktop-workbench">Workbench</a> &bull;
  <a href="#supported-databases">Databases</a> &bull;
  <a href="#surfaces">Surfaces</a> &bull;
  <a href="#security--privacy">Security</a> &bull;
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="#architecture">Architecture</a> &bull;
  <a href="#documentation">Docs</a>
</p>

---

## Desktop Workbench

<p align="center">
  <img src="docs/assets/screenshot.png" alt="qdx-blood desktop workbench querying a throwaway DuckDB database" width="100%" />
  <br />
  <sub>Running against a throwaway local DuckDB database (synthetic sample data).</sub>
</p>

Start with **no arguments** (`qdx-blood`) to launch the native 3-zone workbench featuring a connection switcher & schema tree sidebar, SQL/MongoDB query editor with live risk badges, typed results & document views, inspector, staged edits, DBeaver import, Remote Access federation, and Settings. Any other invocation stays on the headless CLI/server path without initializing the window host.

| Shortcut | Action |
| --- | --- |
| `⌘K` / `Ctrl+K` | Command palette (actions, connections, tables/collections, drafts) |
| `⌘,` / `Ctrl+,` | Settings (General, Editor, Table, Security, MCP `:28430`, Remote API `:28431`, About) |
| `⇧⌘N` | New connection (`prod` automatically enables readonly) |
| `⌘T` | New query tab |
| `⌘↩` / `Ctrl+Enter` | Run active query |
| `⌘⇧E` | Explain query plan |
| `⌘S` / `Ctrl+S` | Save query |

## Supported Databases

Every driver is validated by `qdx.core` **before** a connection is opened and enforces the same policy again inside the driver layer. The root binary links all eight; the registry decides which kinds can be opened.

| Engine (`--driver` aliases) | Package | Category | Connection & Hardening | Explain Plan |
| --- | --- | --- | --- | --- |
| **PostgreSQL** (`postgres`, `postgresql`, `pg`) | `qdx.pg` | SQL | Frontend protocol v3 + `qdx.tls`; pooled, timed-out sessions cancelled & evicted | `EXPLAIN (FORMAT JSON)`, estimated or analyzed |
| **MongoDB** (`mongo`, `mongodb`) | `qdx.mongo` | Document | `OP_MSG` + BSON + SCRAM-SHA-256 + `qdx.tls`; pooled, validated before checkout | `explain` (`queryPlanner` / `executionStats`) |
| **Redis** (`redis`, `valkey`, `dragonfly`) | `qdx.redis` | Key-Value | Pure-Blood RESP2 / RESP3 + `qdx.tls`; single shared `linear` conn, discarded on timeout or non-read | Refused (`InvalidInput`) |
| **SQLite** (`sqlite`, `sqlite3`) | `qdx.sqlite` | Embedded SQL | System `libsqlite3` via C shim; `linear` conn, bounds re-asserted per call | `EXPLAIN QUERY PLAN` (`--analyze` refused) |
| **ClickHouse** (`clickhouse`, `ch`) | `qdx.clickhouse` | OLAP SQL | Pure-Blood HTTP/1.1 + `qdx.tls`; one TCP connection per request | `EXPLAIN json = 1` / `EXPLAIN ANALYZE` |
| **MySQL** (`mysql`) | `qdx.mysql` | SQL | Pure-Blood HandshakeV10 + `qdx.tls`; one connection per call (no session bleed) | `EXPLAIN FORMAT=JSON` / `EXPLAIN ANALYZE` |
| **MariaDB** (`mariadb`, `maria`) | `qdx.mysql` | SQL | Same driver; `max_statement_time` bound, one connection per call | Tabular `EXPLAIN` / `ANALYZE` |
| **DuckDB** (`duckdb`, `duck`) | `qdx.duckdb` | Embedded OLAP | Homebrew `libduckdb` via C shim; `linear` conn, locked down before use | `EXPLAIN (FORMAT JSON)`, estimated or analyzed |

## Surfaces

- **Desktop Workbench (`qdx-blood`)** — 3-zone workbench on Blood's `ui` packages with dark/light themes, staged edits, and five modal sheets (`Effect`-driven via `desktop.blood`).
- **Scriptable CLI (`qdx-blood <cmd>`)** — `connections`, `schema`, `query`, `export`, `draft`, `serve`, `api-keys`, and `remotes` with `--format table|json|jsonl|csv`, stdin piping, and deterministic exit codes (`0`/`1`/`2`/`3`).
- **Remote API (`qdx-blood serve`)** — Lightweight HTTP/HTTPS server exposing local or headless YAML-defined connections via scoped API keys (`<remote>/<connection>`), pre-verify auth throttling with fail-closed saturation, IPv4 / IPv6 `/64` / NAT64 peer bucketing, and self-signed SAN certificates.
- **MCP Server (`qdx-blood mcp`)** — Local JSON-RPC 2.0 MCP server. Keyless `stdio` by default (or opt-in Streamable HTTP on `127.0.0.1:28430` with Keychain bearer token and `--tls`). Exposes **17 read/introspection/explain/export/diagnostics/`draft_query` tools** and **3 resources** (`qdx://connections`, `qdx://schema/{connection}/{object}`, `qdx://drafts`).

## Security & Privacy

- **Zero telemetry, 100% local-first.** No analytics, crash reports, update pings, or license checks leave your machine.
- **OS Keychain-only secrets.** Passwords, URIs, and the MCP HTTP bearer token live strictly in your OS Keychain (`com.qdx.credentials`), never in `connections.toml` or `settings.toml` (`0700` dirs / `0600` files). *Opt-in exception:* `qdx-blood mcp install <client> --transport http` writes a `0600` copy of the bearer token into the third-party client config — prefer the default keyless `stdio` transport and never commit client config files.
- **In-memory hygiene.** Secrets use `SecretString` with explicit `wipe` (`std.text.zeroize`, since Blood has no destructors) and URIs are redacted before entering logs, CLI output, or UI status bars.
- **SQL, MongoDB, Redis & confinement guards.** Round-trip SQL AST re-parsing, backslash-quote differential & dollar-quote checks, every-policy host-escape refusals (PG `COPY`/FDW/`dblink`/host-file functions, ClickHouse `CLICKHOUSE_ALLOWED_ENGINES`, MySQL `INTO OUTFILE`/`DUMPFILE`, SQLite `ATTACH`/`DETACH`/`VACUUM INTO`, DuckDB `INSTALL`/`LOAD`/`ATTACH`/`COPY`/`read_*`), MongoDB cross-DB pipeline blocks, Redis `MEMORY USAGE`/`STRLEN` preflights, and fail-closed cross-driver database confinement (`show_all_databases = false`).
- **Ports all security audit invariants from [`raihanlh/qdx`](https://github.com/raihanlh/qdx) (including Runs 11–13).** See [AGENTS.md](AGENTS.md).

## Quick Start

### Build & run

Requires Blood `0.0.21` (`~/.blood/bin/blood`), a C compiler for the 5 native shims, and these libraries:

| Dependency | Used by | Source |
| --- | --- | --- |
| **OpenSSL 4** (`libcrypto`, `libssl`) | `qdx.crypto`, `qdx.tls` | `/opt/homebrew/include` and `/opt/homebrew/lib` *(keg-only paths refused by Blood `0.0.21`)* |
| **SQLite** (`libsqlite3`) | `qdx.sqlite` | macOS SDK system library (or `libsqlite3-dev` on Linux) |
| **DuckDB** (`libduckdb`) | `qdx.duckdb` | Homebrew `duckdb` (`brew install duckdb`) from `/opt/homebrew/lib` |
| **macOS frameworks** | `qdx.keychain`, `ui` | `Security`, `AppKit`, `Metal`, `QuartzCore`, … |

```sh
export PATH="$HOME/.blood/bin:$PATH"

blood --json check
blood test
blood build qdx.main -o ./qdx-bin

./qdx-bin              # launch the desktop workbench
./qdx-bin --help       # headless CLI help
```

### CLI & profiles

```sh
# Add connections (secrets go strictly to the OS Keychain;
# --uri-stdin keeps credentials out of shell history)
./qdx-bin connections add app-pg     --driver postgres --uri-stdin   # postgres://user:pw@db:5432/app
./qdx-bin connections add shop       --driver mongo    --uri-stdin   # mongodb://user:pw@db:27017/shop
./qdx-bin connections add cache      --driver redis    --uri-stdin   # redis://db:6379/0
./qdx-bin connections add scratch    --driver sqlite   --uri "sqlite://:memory:"
./qdx-bin connections add events     --driver ch       --uri-stdin   # clickhouse://user:pw@db:8123/analytics
./qdx-bin connections add shop-mysql --driver mysql    --uri-stdin   # mysql://user:pw@db:3306/shop
./qdx-bin connections add shop-maria --driver maria    --uri-stdin   # mariadb://user:pw@db:3306/shop
./qdx-bin connections add analytics  --driver duck     --uri "duckdb:///abs/path/db.duckdb"
./qdx-bin connections import dbeaver --dry-run

# Inspect schemas, run queries, explain, export, and review MCP drafts
./qdx-bin connections list
./qdx-bin schema scratch
./qdx-bin query scratch "SELECT 1 AS one" --format table
./qdx-bin query app-pg --explain "SELECT * FROM users"
./qdx-bin query app-pg --explain --analyze "SELECT * FROM users"   # refused on readonly profiles
./qdx-bin export scratch users --format csv --output users.csv
./qdx-bin draft list
```

### MCP server

```sh
# Keyless stdio (default — 17 safe tools)
./qdx-bin mcp --connections app-pg,shop

# Streamable HTTP + TLS (guarded by Keychain bearer token)
./qdx-bin mcp --transport http --tls --bind 127.0.0.1:28430

# Register with a local coding agent (keyless stdio by default)
./qdx-bin mcp install claude-code
```

### Remote API

```sh
# Host: mint a scoped API key and serve over TLS
./qdx-bin api-keys create --label "laptop" --connections app-pg --allow-write
./qdx-bin serve --bind 0.0.0.0:28431 --tls

# Headless YAML config (no OS Keychain required)
./qdx-bin serve init --output qdx-server.yaml
./qdx-bin serve --config qdx-server.yaml --check
./qdx-bin serve healthcheck --url http://127.0.0.1:28431/healthz

# Client: register a remote host and query it like a local profile
printf '%s' "$QDX_API_KEY" | ./qdx-bin remotes add bastion --url https://db-bastion.internal:28431 --api-key-stdin
./qdx-bin remotes import team.yaml
./qdx-bin remotes export --output shared.yaml
./qdx-bin query bastion/app-pg "SELECT 1"
```

## Architecture

Drivers are Blood *services*: only the root executable holds live connections (`Conn`), wiring each driver's `DatabaseDriver` layer strictly for the job that needs it.

```text
qdx query local-pg "SELECT * FROM users"
  └─ qdx.cli parses; qdx.core classifies & builds ExecutionPolicy
      └─ open_local(store, registry, profile, database)  →  Conn::Pg(driver)
          └─ lend(Job::Query(sql, policy), &conn)
              └─ provide { qdx.core.DatabaseDriver.Pg(driver) } { perform(job) }
                  └─ validate_sql_statements_for_driver → SET LOCAL statement_timeout → run → bounded decode
          └─ Conn::close(conn)
```

| Layer | Packages | Role |
| --- | --- | --- |
| **Foundations** | `qdx.crypto`, `qdx.keychain`, `qdx.tls`, `qdx.sql_parser`, `qdx.mongo_wire` | OpenSSL FFI (`SecretString`, constant-time eq, SHA-256, AES-GCM, ECDSA P-256 SAN certs), macOS Keychain shim, audited TLS 1.2/1.3 sockets, pure-Blood multi-dialect SQL scanner/lexer/policy, BSON/`OP_MSG`/SCRAM |
| **Core** | `qdx.core` | Error type, shared models, `DatabaseDriver` service & `DriverRegistry`, `ExecutionPolicy`, validators, profiles, settings, vault, API keys, exports, DBeaver importer, drafts/history/activity |
| **Drivers** | `qdx.pg`, `qdx.mongo`, `qdx.redis`, `qdx.sqlite`, `qdx.clickhouse`, `qdx.mysql`, `qdx.duckdb` | Engine implementations & `DriverFactory` registrations |
| **Surfaces** | `qdx.cli`, `qdx.mcp`, `qdx.remote`, `qdx.ui` | CLI & formatters, safe-tools-only MCP server (17 tools, 3 resources), remote API server/client, desktop workbench |
| **Root** | `qdx` | Service wiring in `main`, `desktop.blood` effect executor, and `Conn` dispatch |

## Documentation

- [AGENTS.md](AGENTS.md) — mandatory security invariants (Runs 1–13) and 8-driver surface rules
- [BLOOD_REFERENCE.md](BLOOD_REFERENCE.md) — Blood `0.0.21` language notes and FFI conventions

### Implementation Notes

- **608/608 workspace tests passing** (`blood test`), including live DuckDB 2.0.1 and SQLite tests, scripted/loopback MySQL, ClickHouse, and Redis suites, headless `qdx.ui` window tests, and root CLI/desktop integration tests.
- Native arm64 binary builds to **~5.8 MiB** (`libsqlite3` and `libduckdb` linked dynamically).
- **DuckDB:** `memory_limit = '256MB'`, `threads = 2`, `max_temp_directory_size = '64MB'`, `enable_external_access = false`, and `lock_configuration = true` are set and read back on every connection before handoff (`disabled_filesystems = 'LocalFileSystem'` on readonly and `:memory:` connections).
- **SQLite:** macOS system `libsqlite3` is compiled with `DEFAULT_MEMSTATUS=0` and `OMIT_LOAD_EXTENSION`; `PRAGMA hard_heap_limit` is still issued on every call and enforced strictly on builds with memory accounting, while `SQLITE_LIMIT_ATTACHED = 0`, `SQLITE_LIMIT_LENGTH = 2 MiB + 1`, and `SQLITE_LIMIT_COLUMN = 256` bound every connection.

## License

Licensed under the [MIT License](LICENSE) &copy; 2026 Raihan Luthfi Haryawan.

Rewrite of [`qdx`](https://github.com/raihanlh/qdx) (Rust + GPUI).
