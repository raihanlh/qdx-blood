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
| `qdx.sqlite` | `crates/qdx_sqlite` | SQLite driver over the system `libsqlite3` through a C shim: `linear` `SqliteConn`/`SqliteDriver` (explicit close, no leak), bounds re-asserted and read back on every call (`SQLITE_LIMIT_ATTACHED = 0`, `SQLITE_LIMIT_LENGTH = 2 MiB + 1`, `SQLITE_LIMIT_COLUMN = 256`, `PRAGMA hard_heap_limit = 64 MiB`), deadline interrupt, per-cell `ByteBudget` charged before any copy, `ATTACH`/`DETACH`/`VACUUM INTO` refused under every policy, introspection over `sqlite_master` and the `pragma_*` functions, `EXPLAIN QUERY PLAN`, staged edits |
| `qdx.duckdb` | `crates/qdx_duckdb` | DuckDB driver over Homebrew's `libduckdb` through a C shim: `linear` `DuckdbConn`/`DuckdbDriver` (explicit close, no leak), every connection locked down before it is handed out and read back (`memory_limit = '256MB'`, `threads = 2`, `max_temp_directory_size = '64MB'`, then `enable_external_access = false`, `disabled_filesystems = 'LocalFileSystem'` on readonly and `:memory:` connections, then `lock_configuration = true`), a read-only transaction per readonly call, `duckdb_interrupt` watchdog per deadline, composites measured by a non-recursive walk and JSON trees charged by memory before the per-cell `ByteBudget` copy, `INSTALL`/`LOAD`/`ATTACH`/`DETACH`/`COPY`/`CREATE SECRET`/`read_*` refused under every policy, introspection over `duckdb_tables()`/`duckdb_views()`/`duckdb_columns()`/`duckdb_constraints()`/`duckdb_indexes()`, `EXPLAIN (FORMAT JSON)` estimated and measured, staged edits |
| `qdx.cli` | `crates/qdx_cli` | CLI parser, subcommands, `table`/`json`/`jsonl`/`csv` formatters, exit codes (`0`/`1`/`2`/`3`), typed confirmation |
| `qdx.mcp` | `crates/qdx_mcp` | Safe-tools-only JSON-RPC 2.0 MCP server (15 tools, 3 resources, `stdio` + Streamable HTTP/TLS) and client installer |
| `qdx.remote` | `crates/qdx_remote` | Remote HTTP/HTTPS API server (pre-verify auth throttling, IPv4/`/64` caps, stale key cache cutoff, TLS SAN checks) and `HttpRemoteConnector` |
| `qdx.ui` | `crates/qdx_ui` | Desktop workbench on Blood's `ui` packages: palette, model, keyboard actions and primitives, the three-zone views (sidebar, query pane, results grid, inspector, staged-edit bar), and the five modal sheets over them (new/edit connection, DBeaver import, export, `⌘K` command palette, `⌘,` settings) with the `run_desktop_with_effects` window entry and headless tests |
| `qdx` | `crates/qdx` | Root executable (`qdx.main`): every CLI subcommand, `mcp` and `serve` on the headless path, and the desktop workbench when started with no arguments, with what its messages ask for carried out by the desktop host of `desktop.blood` |

## Build, Test & Run

Requires Blood `0.0.21` (`~/.blood/bin/blood`) and Homebrew OpenSSL linked at `/opt/homebrew/include` and `/opt/homebrew/lib`.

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
- All 578 workspace tests pass (`blood test`), 23 of them the live tests of `qdx.duckdb` over `:memory:` and temporary database files on DuckDB 2.0.1, 24 of them the live tests of `qdx.sqlite` over `:memory:` and temporary database files on the system engine, 29 of them the headless tests of `qdx.ui` that step every zone and every sheet into `ui.Window.headless` and `ui.FakeShell`, and 5 of them the desktop host's own in `desktop_tests.blood`, over a temporary config directory and an in-memory keychain; the native binary builds to ~4.6 MB on macOS arm64: the desktop's native UI host is linked in, which is what takes it up from the ~2.7 MB of the headless-only build.
- `qdx.duckdb` links Homebrew's DuckDB with `-lduckdb` from `/opt/homebrew/lib` against `/opt/homebrew/include/duckdb.h` (DuckDB 2.0.1 on this machine), the one linked prefix Blood admits. The engine reports the memory limit a little under the 256 MiB put on (it keeps a share for itself, `244.1 MiB` here), so the shim reads it back and refuses a connection that reports more than was asked for or less than half of it. A `MAP` vector is a list of `STRUCT(key, value)` entries, and the children of a fetched chunk may be dictionary-encoded, so the shim copies each column once into a flat vector before any nested value is walked.
- `qdx.sqlite` links the system SQLite with `-lsqlite3` (the SDK's `<sqlite3.h>`; Blood refuses keg-only Homebrew paths). The macOS system library is built `DEFAULT_MEMSTATUS=0` and `OMIT_LOAD_EXTENSION`: it can hold no hard heap limit (`PRAGMA hard_heap_limit` reads back 0), so the driver puts the PRAGMA on for every call, fails closed where an engine with memory accounting does not read it back, and reports what the engine guarantees in `SqliteDriver.limits`; a row stays bounded by the column limit times the length limit, and `load_extension()` is not a function there at all.
