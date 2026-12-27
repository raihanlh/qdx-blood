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
  <img src="https://img.shields.io/badge/tests-608_passing-16a34a" alt="608 tests passing" />
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" />
</p>

<p align="center">
  <a href="#desktop-workbench">Screenshot</a> &bull;
  <a href="#drivers">Drivers</a> &bull;
  <a href="#architecture">Architecture</a> &bull;
  <a href="#build-test--run">Build &amp; Run</a> &bull;
  <a href="#security-invariants">Security</a>
</p>

---

## Desktop Workbench

<p align="center">
  <img src="docs/assets/screenshot.png" alt="qdx-blood desktop workbench querying a throwaway DuckDB database" width="100%" />
  <br />
  <sub>Running against a throwaway local DuckDB database (synthetic sample data).</sub>
</p>

Start with **no arguments** to launch the native workbench directly (`qdx-blood`). Any other invocation stays on the headless CLI/server path without initializing the window host.

| Shortcut | Action |
| --- | --- |
| `⌘K` | Command palette (actions, connections, tables/collections, drafts) |
| `⌘,` | Settings (General, Editor, Table, Security, MCP `:28430`, Remote API `:28431`, About) |
| `⇧⌘N` | New connection (`prod` automatically enables readonly) |
| `⌘↩` | Run active query |
| `Esc` | Close active modal sheet |

## Drivers

Every driver is validated by `qdx.core` **before** a connection is opened and enforces the same policy again inside the driver layer. The root binary links all eight; the registry decides which kinds can be opened.

| Driver (`--driver` aliases) | Package | Wire / Engine | Connection Model | Explain Plan |
| --- | --- | --- | --- | --- |
| **PostgreSQL** (`postgres`, `postgresql`, `pg`) | `qdx.pg` | Frontend protocol v3 over TCP + `qdx.tls` | Pooled; timed-out sessions cancelled & evicted | `EXPLAIN (FORMAT JSON)`, estimated or analyzed |
| **MongoDB** (`mongo`, `mongodb`) | `qdx.mongo` | `OP_MSG` + BSON + SCRAM-SHA-256 + `qdx.tls` | Pooled; validated before checkout | `explain` (`queryPlanner` / `executionStats`) |
| **Redis** (`redis`, `valkey`, `dragonfly`) | `qdx.redis` | Pure-Blood RESP2 / RESP3 + `qdx.tls` | Single shared `linear` conn; discarded on timeout or non-read | Refused (`InvalidInput`) |
| **SQLite** (`sqlite`, `sqlite3`) | `qdx.sqlite` | System `libsqlite3` via C shim | `linear` conn; bounds re-asserted per call | `EXPLAIN QUERY PLAN` (`--analyze` refused) |
| **ClickHouse** (`clickhouse`, `ch`) | `qdx.clickhouse` | Pure-Blood HTTP/1.1 + `qdx.tls` | One TCP connection per request | `EXPLAIN json = 1` / `EXPLAIN ANALYZE` |
| **MySQL** (`mysql`) | `qdx.mysql` | Pure-Blood HandshakeV10 + `qdx.tls` | One connection per call (no session bleed) | `EXPLAIN FORMAT=JSON` / `EXPLAIN ANALYZE` |
| **MariaDB** (`mariadb`, `maria`) | `qdx.mysql` | Same driver; `max_statement_time` bound | One connection per call | Tabular `EXPLAIN` / `ANALYZE` |
| **DuckDB** (`duckdb`, `duck`) | `qdx.duckdb` | Homebrew `libduckdb` via C shim | `linear` conn; locked down before use | `EXPLAIN (FORMAT JSON)`, estimated or analyzed |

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

## Build, Test & Run

### Prerequisites

- Blood `0.0.21` (`~/.blood/bin/blood`) and a C compiler for the 5 native shims
- **OpenSSL 4** (`libcrypto`, `libssl`) linked from `/opt/homebrew/include` and `/opt/homebrew/lib` *(Blood `0.0.21` refuses keg-only Homebrew paths)*
- **SQLite** (`libsqlite3`) from the macOS SDK (or `libsqlite3-dev` on Linux)
- **DuckDB** (`brew install duckdb`) linked from `/opt/homebrew/lib`
- macOS system frameworks (`Security`, `AppKit`, `Metal`, `QuartzCore`, …)

### Commands

```sh
export PATH="$HOME/.blood/bin:$PATH"

blood --json check
blood test
blood build qdx.main -o ./qdx-bin

./qdx-bin              # launch desktop workbench
./qdx-bin --help       # headless CLI help
```

### Usage Examples

```sh
# Add profiles (URI read from stdin keeps credentials out of shell history)
./qdx-bin connections add app-pg     --driver postgres --uri-stdin   # postgres://user:pw@db:5432/app
./qdx-bin connections add shop       --driver mongo    --uri-stdin   # mongodb://user:pw@db:27017/shop
./qdx-bin connections add scratch    --driver sqlite   --uri 'sqlite://:memory:'
./qdx-bin connections add cache      --driver redis    --uri-stdin   # redis://db:6379/0
./qdx-bin connections add events     --driver ch       --uri-stdin   # clickhouse://user:pw@db:8123/analytics
./qdx-bin connections add shop-mysql --driver mysql    --uri-stdin   # mysql://user:pw@db:3306/shop
./qdx-bin connections add shop-maria --driver maria    --uri-stdin   # mariadb://user:pw@db:3306/shop
./qdx-bin connections add analytics  --driver duck     --uri 'duckdb:///abs/path/db.duckdb'

# Introspect, query, explain, and export
./qdx-bin connections list
./qdx-bin schema scratch
./qdx-bin query scratch "SELECT 1 AS one"
./qdx-bin query app-pg --explain "SELECT * FROM users"
./qdx-bin query app-pg --explain --analyze "SELECT * FROM users"   # refused on readonly profiles
./qdx-bin export scratch users --format csv --output users.csv

# MCP server & remote federation API
./qdx-bin mcp                                                      # keyless stdio (17 safe tools)
./qdx-bin mcp --transport http --tls                               # Streamable HTTP + bearer token
./qdx-bin serve init --output qdx-server.yaml
./qdx-bin serve --config qdx-server.yaml --check
./qdx-bin serve healthcheck --url http://127.0.0.1:28431/healthz
./qdx-bin remotes import team.yaml
./qdx-bin remotes export --output shared.yaml
```

## Security Invariants

`qdx-blood` ports all security audit invariants from [`raihanlh/qdx`](https://github.com/raihanlh/qdx), including Run 11–13 tightenings:

- **SQL & confinement:** AST round-trip re-parsing, backslash-quote differential & dollar-quote checks, per-dialect readonly allow-lists, every-policy host-escape refusals (PG `COPY`/FDW/`dblink`/host-file functions, ClickHouse `CLICKHOUSE_ALLOWED_ENGINES` & external functions, MySQL `INTO OUTFILE`/`DUMPFILE`, SQLite `ATTACH`/`DETACH`/`VACUUM INTO`, DuckDB `INSTALL`/`LOAD`/`ATTACH`/`COPY`/`read_*`), and fail-closed cross-driver database confinement.
- **MongoDB & Redis:** structural pipeline validation under both readonly and write policies, server-side `maxTimeMS`, `MEMORY USAGE`/`STRLEN` preflights, `KEYS`/`DUMP` refused, `MAX_REPLY_DEPTH = 64`.
- **Vault, Remote API & MCP:** canonical `secret_key` binding, `QDX_REMOTE_[A-Z0-9_]+` env allow-list, `SecretString` explicit wipe, pre-verify auth throttling with fail-closed saturation, IPv4 / IPv6 `/64` / NAT64 peer bucketing, and TLS enforcement.

See [AGENTS.md](AGENTS.md) for the complete invariant reference and [BLOOD_REFERENCE.md](BLOOD_REFERENCE.md) for Blood `0.0.21` language notes.

## Implementation Notes

- **608/608 workspace tests passing** (`blood test`), including live DuckDB 2.0.1 and SQLite tests, scripted/loopback MySQL, ClickHouse, and Redis suites, headless `qdx.ui` window tests, and root CLI/desktop integration tests.
- Native arm64 binary builds to **~5.8 MiB** (`libsqlite3` and `libduckdb` linked dynamically).
- **DuckDB:** `memory_limit = '256MB'`, `threads = 2`, `max_temp_directory_size = '64MB'`, `enable_external_access = false`, and `lock_configuration = true` are set and read back on every connection before handoff (`disabled_filesystems = 'LocalFileSystem'` on readonly and `:memory:` connections).
- **SQLite:** macOS system `libsqlite3` is compiled with `DEFAULT_MEMSTATUS=0` and `OMIT_LOAD_EXTENSION`; `PRAGMA hard_heap_limit` is still issued on every call and enforced strictly on builds with memory accounting, while `SQLITE_LIMIT_ATTACHED = 0`, `SQLITE_LIMIT_LENGTH = 2 MiB + 1`, and `SQLITE_LIMIT_COLUMN = 256` bound every connection.

## License

Licensed under the [MIT License](LICENSE) &copy; 2026 Raihan Luthfi Haryawan.
