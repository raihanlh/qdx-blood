# qdx-blood

A Blood (`0.0.21`) rewrite of [`qdx`](../qdx) — universal database connector for PostgreSQL, MongoDB, SQLite, MySQL, MariaDB, Redis, ClickHouse and DuckDB with a CLI, safe-tools-only MCP server, remote HTTP/HTTPS federation API, and a native desktop workbench.

## Workspace Layout

| Package | Path | Purpose |
| --- | --- | --- |
| `qdx.crypto` | `deps/crypto` | OpenSSL FFI (`SecretString`, `constant_time_eq`, `random_bytes`, `sha256`, `aes256_gcm`, `aes128_cbc_decrypt`, self-signed ECDSA P-256 SAN certs) |
| `qdx.keychain` | `deps/keychain` | macOS `Security.framework` shim (`com.qdx.credentials`) + `MemorySecretStore` |
| `qdx.sql_parser` | `deps/sql_parser` | Pure-Blood SQL scanner and lexer (PostgreSQL, SQLite, ClickHouse, MySQL/MariaDB, DuckDB), backslash-quote differential and dollar-quote checks, per-dialect readonly walker and function allow-lists, every-policy host-escape refusals, database confinement, and classifier |
| `qdx.mongo_wire` | `deps/mongo_wire` | 14-type BSON codec, `OP_MSG` framing, URI parser, `SCRAM-SHA-256` helpers |
| `qdx.tls` | `deps/tls` | Audited OpenSSL TLS 1.2/1.3 client & server socket shim (`linear struct TlsConn`) |
| `qdx.core` | `crates/qdx_core` | Core model, `DatabaseDriver` service, policy enforcement, profiles, settings, vault, API keys, exports, DBeaver importer, drafts/history/activity/saved queries, remote store |
| `qdx.pg` | `crates/qdx_pg` | PostgreSQL v3 wire driver with audited TLS, bounded decoders/errors, per-statement `SET LOCAL statement_timeout`, cancel/evict, introspection, `EXPLAIN FORMAT JSON` |
| `qdx.mongo` | `crates/qdx_mongo` | MongoDB driver over `qdx.mongo_wire` with audited TLS, `maxTimeMS`, cross-db/readonly guards, schema sampling |
| `qdx.redis` | `crates/qdx_redis` | Redis / Valkey / Dragonfly driver in pure Blood: RESP2 and RESP3 codec, audited TLS, `parse_and_validate_redis_commands` before a connection is taken, every read bounded by its arguments or sized by the server first (`STRLEN`, `HLEN`, `MEMORY USAGE`), `KEYS`/`DUMP` refused, `MAX_REPLY_DEPTH = 64`, a connection that timed out thrown away and never recycled |
| `qdx.sqlite` | `crates/qdx_sqlite` | SQLite driver over the system `libsqlite3` through a C shim: `linear` `SqliteConn`/`SqliteDriver` (explicit close, no leak), bounds re-asserted and read back on every call (`SQLITE_LIMIT_ATTACHED = 0`, `SQLITE_LIMIT_LENGTH = 2 MiB + 1`, `SQLITE_LIMIT_COLUMN = 256`, `PRAGMA hard_heap_limit = 64 MiB`), deadline interrupt, per-cell `ByteBudget` charged before any copy, `ATTACH`/`DETACH`/`VACUUM INTO` refused under every policy, introspection over `sqlite_master` and the `pragma_*` functions, `EXPLAIN QUERY PLAN`, staged edits |
| `qdx.clickhouse` | `crates/qdx_clickhouse` | ClickHouse driver in pure Blood over the server's HTTP/1.1 interface: audited TLS, never a redirect followed (the credentials travel in `X-ClickHouse-User`/`X-ClickHouse-Key`), every body cut off at `MAX_RESULT_BYTES` before it is parsed, `readonly=1` and `max_execution_time` on every request, the reaching-out functions (`file`, `url`, `s3`, `remote`, ...), the external table engines and `INTO OUTFILE` / `FROM INFILE` refused under every policy, `CLICKHOUSE_ALLOWED_ENGINES` fail-closed on the engine tokens, `EXPLAIN` |
| `qdx.mysql` | `crates/qdx_mysql` | MySQL and MariaDB driver in pure Blood: HandshakeV10, the `SSLRequest` upgrade over `qdx.tls` (`Prefer` falls back to plaintext only on `NoClientSslFlagFromServer`), `caching_sha2_password` and `mysql_native_password`, a connection per call inside `START TRANSACTION READ ONLY` for a readonly batch, `max_execution_time` / `max_statement_time` on the server, database confinement compared case-sensitively, `INTO OUTFILE` / `INTO DUMPFILE` refused under every policy, `EXPLAIN` with an iterative, capped outline parser |
| `qdx.duckdb` | `crates/qdx_duckdb` | DuckDB driver over Homebrew's `libduckdb` through a C shim: `linear` `DuckdbConn`/`DuckdbDriver` (explicit close, no leak), every connection locked down before it is handed out and read back (`memory_limit = '256MB'`, `threads = 2`, `max_temp_directory_size = '64MB'`, then `enable_external_access = false`, `disabled_filesystems = 'LocalFileSystem'` on readonly and `:memory:` connections, then `lock_configuration = true`), a read-only transaction per readonly call, `duckdb_interrupt` watchdog per deadline, composites measured by a non-recursive walk and JSON trees charged by memory before the per-cell `ByteBudget` copy, `INSTALL`/`LOAD`/`ATTACH`/`DETACH`/`COPY`/`CREATE SECRET`/`read_*` refused under every policy, introspection over `duckdb_tables()`/`duckdb_views()`/`duckdb_columns()`/`duckdb_constraints()`/`duckdb_indexes()`, `EXPLAIN (FORMAT JSON)` estimated and measured, staged edits |
| `qdx.cli` | `crates/qdx_cli` | CLI parser, subcommands, `table`/`json`/`jsonl`/`csv` formatters, exit codes (`0`/`1`/`2`/`3`), typed confirmation |
| `qdx.mcp` | `crates/qdx_mcp` | Safe-tools-only JSON-RPC 2.0 MCP server (15 tools, 3 resources, `stdio` + Streamable HTTP/TLS) and client installer |
| `qdx.remote` | `crates/qdx_remote` | Remote HTTP/HTTPS API server (pre-verify auth throttling, IPv4/`/64` caps, stale key cache cutoff, TLS SAN checks) and `HttpRemoteConnector` |
| `qdx.ui` | `crates/qdx_ui` | Desktop workbench on Blood's `ui` packages: palette, model, keyboard actions and primitives, the three-zone views (sidebar, query pane, results grid, inspector, staged-edit bar), and the five modal sheets over them (new/edit connection, DBeaver import, export, `⌘K` command palette, `⌘,` settings) with the `run_desktop_with_effects` window entry and headless tests |
| `qdx` | `crates/qdx` | Root executable (`qdx.main`): every CLI subcommand, `mcp` and `serve` on the headless path, and the desktop workbench when started with no arguments, with what its messages ask for carried out by the desktop host of `desktop.blood`. It links all eight driver packages: one `Factory` per kind in the `DriverRegistry`, one `Conn` variant per package, and `lend`, which provides the driver's `DatabaseDriver` layer for the one job that needs it |

## Drivers

Every driver is judged by the policy of `qdx.core` before it hears of a statement, and enforces the policy again itself, so no caller gets past it. The root binary links all eight; the registry, not the command line, says whether a profile can be opened, and a kind with no factory is refused before a credential is read.

| Driver (`--driver` names) | Package | Speaks | Connection | Plan |
| --- | --- | --- | --- | --- |
| PostgreSQL (`postgres`, `postgresql`, `pg`) | `qdx.pg` | Frontend protocol v3 over TCP, TLS via `qdx.tls` | Pooled per profile; a session a timeout left mid-statement is cancelled and evicted, never recycled | `EXPLAIN (FORMAT JSON)`, estimated or analyzed |
| MongoDB (`mongo`, `mongodb`) | `qdx.mongo` | `OP_MSG` and BSON over `qdx.mongo_wire`, SCRAM-SHA-256, TLS via `qdx.tls` | Pooled per profile; a command is validated before a connection is even taken | `explain` command, `queryPlanner` or `executionStats` |
| Redis (`redis`, `valkey`, `dragonfly`) | `qdx.redis` | RESP2 / RESP3 over TCP, TLS via `qdx.tls` | One shared connection, opened on first use; thrown away whenever a call times out or a batch held anything but an allow-listed read | None (refused as `InvalidInput`) |
| SQLite (`sqlite`, `sqlite3`) | `qdx.sqlite` | The system `libsqlite3` through `c/qdx_sqlite.c` | One `linear` connection per profile, closed explicitly; bounds re-asserted per call | `EXPLAIN QUERY PLAN` outline; `--analyze` refused |
| ClickHouse (`clickhouse`, `ch`) | `qdx.clickhouse` | HTTP/1.1 over TCP, TLS via `qdx.tls` | One TCP connection per request; the driver holds the configuration alone | `EXPLAIN json = 1` (a plain `EXPLAIN` on an old server), or `EXPLAIN ANALYZE` |
| MySQL (`mysql`) | `qdx.mysql` | Native protocol (HandshakeV10, `COM_QUERY`), TLS via `qdx.tls` | One connection per call; nothing of a session reaches the next call | `EXPLAIN FORMAT=JSON` (the tabular plan on MySQL 5.6), or `EXPLAIN ANALYZE` |
| MariaDB (`mariadb`, `maria`) | `qdx.mysql` | The same protocol and driver as MySQL; `max_statement_time` bounds a statement | One connection per call | The tabular `EXPLAIN`, or `ANALYZE` |
| DuckDB (`duckdb`, `duck`) | `qdx.duckdb` | Homebrew's `libduckdb` through `c/qdx_duckdb.c` | One `linear` connection per profile, closed explicitly; locked down before it is handed out | `EXPLAIN (FORMAT JSON)`, estimated or analyzed |

## Architecture

| Layer | Packages | Role |
| --- | --- | --- |
| Foundations | `qdx.crypto`, `qdx.keychain`, `qdx.tls`, `qdx.sql_parser`, `qdx.mongo_wire` | OpenSSL FFI (`SecretString`, constant-time compares, SHA-256, AES-GCM, self-signed certs), the macOS keychain shim, the audited TLS transport, the pure-Blood multi-dialect SQL scanner/lexer with readonly walkers, host-escape refusals, confinement and the classifier, and the BSON/`OP_MSG`/SCRAM wire |
| Core | `qdx.core` | The one error type, the model every driver hands back, the `DatabaseDriver` service contract with `DriverRegistry`, `ExecutionPolicy` (readonly, `max_rows`, `timeout_ms`), the validators every driver runs first (`validate_sql_statements_for_driver`, `parse_and_validate_mongo_command`, `parse_and_validate_redis_commands`, `ensure_sql_confined`), profiles, the vault, API keys, exports, the DBeaver importer, drafts, history, settings and the remote store |
| Drivers | `qdx.pg`, `qdx.mongo`, `qdx.redis`, `qdx.sqlite`, `qdx.clickhouse`, `qdx.mysql`, `qdx.duckdb` | One package per engine, each giving a `layer` for `qdx.core.DatabaseDriver` over its own connection type and a `DriverFactory` for what it offers before a connection is open |
| Surfaces | `qdx.cli`, `qdx.mcp`, `qdx.remote`, `qdx.ui` | The command line and its formatters, the MCP server, the remote API server and client, and the desktop workbench; none of them talks to a database, they ask for a driver through the service |
| Root | `qdx` | Wires the services once in `main` and lends a connection to whatever needs it |

A driver is a *service* in Blood, so the root is the only place a live connection exists. `Factory` is the closed `enum` of the driver packages this build links; `App.open` registers one per `DriverKind` in `qdx.core.DriverRegistry`, and `open_local` refuses a kind that has none before it reads a credential. `Conn` is the closed `enum` of live connections (`Pg`, `Mongo`, `Sqlite`, `Redis`, `Clickhouse`, `Mysql`, `Duckdb`, `Remote`), and `lend` runs one `Job` on it under the layer of its driver:

```text
qdx query local-pg "SELECT * FROM users"
  └─ qdx.cli parses; qdx.core classifies and builds the ExecutionPolicy
      └─ open_local(store, registry, profile, database)  →  Conn::Pg(driver)
          └─ lend(Job::Query(sql, policy), &conn)
              └─ provide { qdx.core.DatabaseDriver.Pg(driver) } { perform(job) }
                  └─ validate_sql_statements_for_driver → SET LOCAL statement_timeout → run → bounded decode
          └─ Conn::close(conn) when the request is answered
```

The services `main` provides are `std.sys.Host`, `std.os.Libc`, `qdx.crypto.Openssl`, `qdx.keychain.Security`, `qdx.tls.OpensslTls`, `qdx.sqlite.Engine`, `qdx.duckdb.Engine`, `qdx.core.SecretStore.OsKeychain(..)` and `qdx.core.QueryClassifier.Policy`; `ui.WindowHost` is added on the no-argument (desktop) branch alone. The SQLite and DuckDB layers name their engines in their `needs`, so every function that can reach a connection carries `qdx.sqlite.Engine` and `qdx.duckdb.Engine` in its own.

Each surface reaches every driver the same way: the CLI through `open_local`, the MCP server and the remote API through a `PendingTool` / `PendingRequest` the root lends a connection to (`finish_tool`, `lend_http_tool`, `lend_api_request`), and the desktop through `execute_ui_effects` in `desktop.blood`, which opens a connection per effect and closes it when the effect is carried out.

## Build, Test & Run

Requires Blood `0.0.21` (`~/.blood/bin/blood`), a C compiler for the five shims, and the three native libraries the drivers and the transport link:

| Dependency | Used by | Where it comes from |
| --- | --- | --- |
| OpenSSL 4 (`libcrypto`, `libssl`) | `qdx.crypto`, `qdx.tls` | Homebrew, linked from `/opt/homebrew/include` and `/opt/homebrew/lib` (the one linked prefix Blood admits; it refuses keg-only paths such as `/opt/homebrew/opt/openssl@3`) |
| SQLite (`libsqlite3`) | `qdx.sqlite` | The macOS system library, `-lsqlite3` against the SDK's own `<sqlite3.h>`; on Linux the distribution's `libsqlite3-dev` |
| DuckDB (`libduckdb`) | `qdx.duckdb` | Homebrew's `duckdb` (`brew install duckdb`), `-lduckdb` from `/opt/homebrew/lib` against `/opt/homebrew/include/duckdb.h`, with an `rpath` of `/opt/homebrew/lib` |
| macOS frameworks (`Security`, `AppKit`, `Metal`, `QuartzCore`, ...) | `qdx.keychain`, the desktop's `ui` host | The macOS SDK |

```sh
export PATH="$HOME/.blood/bin:$PATH"

blood --json check
blood test
blood build qdx.main -o ./qdx-bin

./qdx-bin --help
./qdx-bin --version
./qdx-bin connections list --local-only
./qdx-bin mcp
./qdx-bin serve init --output qdx-server.yaml
./qdx-bin serve --config qdx-server.yaml --check
```

### Eight drivers from one command line

A profile is added once, with its credential read from stdin so it never reaches the shell history, and kept in the OS keychain. Every driver takes each of its names, in any letter case:

```sh
./qdx-bin connections add app-pg   --driver postgres   --uri-stdin   # postgres://user:pw@db:5432/app
./qdx-bin connections add shop     --driver mongo      --uri-stdin   # mongodb://user:pw@db:27017/shop
./qdx-bin connections add scratch  --driver sqlite     --uri 'sqlite://:memory:'   # or sqlite:///abs/path/db.sqlite
./qdx-bin connections add cache    --driver redis      --uri-stdin   # redis://db:6379/0
./qdx-bin connections add events   --driver ch         --uri-stdin   # clickhouse://user:pw@db:8123/analytics
./qdx-bin connections add shop-mysql --driver mysql    --uri-stdin   # mysql://user:pw@db:3306/shop
./qdx-bin connections add shop-maria --driver maria    --uri-stdin   # mariadb://user:pw@db:3306/shop
./qdx-bin connections add analytics --driver duck      --uri 'duckdb:///abs/path/db.duckdb'   # or duckdb://:memory:

./qdx-bin connections list
./qdx-bin schema scratch                       # the schema tree of the connection
./qdx-bin schema shop-mysql shop.orders        # columns, keys and indexes of one table
./qdx-bin query scratch "SELECT 1 AS one"      # runs under the profile's policy: readonly unless --allow-write
./qdx-bin query app-pg --explain "SELECT * FROM users"              # the plan, nothing run
./qdx-bin query app-pg --explain --analyze "SELECT * FROM users"    # runs it for the plan; refused on a readonly profile
./qdx-bin export scratch users --format csv --output users.csv
./qdx-bin mcp                                   # the 15 safe tools over stdio, for a coding agent
./qdx-bin mcp --transport http --tls            # Streamable HTTP, guarded by the daemon's token
./qdx-bin serve --check                         # judge the configuration, listen nowhere
./qdx-bin serve healthcheck --url http://127.0.0.1:28431/healthz   # a liveness probe, no key sent
./qdx-bin remotes test bastion                  # ask one remote host what it exposes
./qdx-bin remotes import team.yaml               # a manifest of hosts, no keys in it; each destination spelled out
./qdx-bin remotes export --output shared.yaml   # the manifest again, `api_key_env` names kept and keys never
```

### Desktop workbench

`qdx` started with **no arguments at all** opens the desktop workbench instead of printing help. The
local profiles are loaded as its connections, `settings.toml` as its settings (including the dark or
light mode), and the drafts an agent left as the ones waiting for review:

```sh
./qdx-bin          # the desktop workbench
```

`⌘K` opens the command palette (actions, connections, tables and collections, drafts), `⌘,` the
settings (General, Editor, Table, Security, MCP on port 28430, Remote Access on port 28431, About),
`⇧⌘N` a new connection (picking the `prod` environment turns readonly on by itself), and the palette
also reaches the DBeaver import and the export sheet. The sheets are modal: only one is open at a
time, and `Escape`, the `×` or `Cancel` closes it.

Every other invocation stays on the headless path: `main` provides the desktop's window host only on
the no-argument branch, so `--help`, any subcommand, `mcp` and `serve` start without touching the
desktop.

The workbench itself never touches a store or a driver: what a message asks for beyond its state comes
back as an `Effect`, and bare `qdx` hands each one to `execute_ui_effects` in `crates/qdx/src/desktop.blood`,
which carries it out live. A connection saved from its sheet is written as a profile with its password in
the keychain; a query or a plan runs on the connection of its tab, judged again by the policy of `qdx.core`
once the `:param` values are in place (a value cannot raise the risk past what was confirmed, and nothing
but a safe read runs on a locked connection); staged edits apply in one batch; an export writes its file;
the settings, the DBeaver import, a dismissed draft and an MCP client entry all reach their stores. The
host also serves what the window needs but no message asks for: the schema tree of the connection the
sidebar shows, and the first page of a browse tab, each asked for once.

## Notes

- All 7 security audit-round invariants from `qdx/AGENTS.md` are documented in [AGENTS.md](AGENTS.md).
- Blood `0.0.21` refuses keg-only Homebrew paths; OpenSSL is linked from `/opt/homebrew/include` and `/opt/homebrew/lib` (OpenSSL 4.1.1 on this machine).
- All 608 workspace tests pass (`blood test`), 23 of them the live tests of `qdx.duckdb` over `:memory:` and temporary database files on DuckDB 2.0.1, 24 of them the live tests of `qdx.sqlite` over `:memory:` and temporary database files on the system engine, 17 of `qdx.mysql`, 14 of `qdx.clickhouse` and 33 of `qdx.redis` over scripted sessions and loopback stand-in servers, 37 of them the headless tests of `qdx.ui` that step every zone and every sheet into `ui.Window.headless` and `ui.FakeShell`, and 21 of them the root's own: 16 in `main_tests.blood` and 5 in `desktop_tests.blood`, over a temporary config directory and an in-memory keychain, two of which drive a live `:memory:` SQLite and a live `:memory:` DuckDB through the root's `open_local`, `query`, `schema_tree`, `object_schema`, `browse`, `explain`, `apply_edits` and `health`, and then through `qdx query` and `qdx schema` themselves. The native binary builds to about 5.6 MiB on macOS arm64 (`libsqlite3` and `libduckdb` are linked dynamically, from `/usr/lib` and `/opt/homebrew/lib`); the desktop's native UI host is linked in on every path.
- The root links all eight driver packages and provides their services once, in `main`: `qdx.sqlite.Engine` and `qdx.duckdb.Engine` beside the OpenSSL, keychain and TLS shims. A SQLite, DuckDB or Redis driver is `linear`, so `Conn.close` is what releases it, exactly once, when the request it was opened for is answered; ClickHouse and MySQL hold no connection between calls, and a federated `Remote` holds none at all.
- `qdx.duckdb` links Homebrew's DuckDB with `-lduckdb` from `/opt/homebrew/lib` against `/opt/homebrew/include/duckdb.h` (DuckDB 2.0.1 on this machine), the one linked prefix Blood admits. The engine reports the memory limit a little under the 256 MiB put on (it keeps a share for itself, `244.1 MiB` here), so the shim reads it back and refuses a connection that reports more than was asked for or less than half of it. A `MAP` vector is a list of `STRUCT(key, value)` entries, and the children of a fetched chunk may be dictionary-encoded, so the shim copies each column once into a flat vector before any nested value is walked.
- `qdx.sqlite` links the system SQLite with `-lsqlite3` (the SDK's `<sqlite3.h>`; Blood refuses keg-only Homebrew paths). The macOS system library is built `DEFAULT_MEMSTATUS=0` and `OMIT_LOAD_EXTENSION`: it can hold no hard heap limit (`PRAGMA hard_heap_limit` reads back 0), so the driver puts the PRAGMA on for every call, fails closed where an engine with memory accounting does not read it back, and reports what the engine guarantees in `SqliteDriver.limits`; a row stays bounded by the column limit times the length limit, and `load_extension()` is not a function there at all.
