# qdx-blood

A Blood (`0.0.21`) rewrite of [`qdx`](../qdx) — universal database connector for PostgreSQL and MongoDB with a CLI, safe-tools-only MCP server, and remote HTTP/HTTPS federation API.

## Workspace Layout

| Package | Path | Purpose |
| --- | --- | --- |
| `qdx.crypto` | `deps/crypto` | OpenSSL FFI (`SecretString`, `constant_time_eq`, `random_bytes`, `sha256`, `aes256_gcm`, `aes128_cbc_decrypt`, self-signed ECDSA P-256 SAN certs) |
| `qdx.keychain` | `deps/keychain` | macOS `Security.framework` shim (`com.qdx.credentials`) + `MemorySecretStore` |
| `qdx.sql_parser` | `deps/sql_parser` | Pure-Blood PostgreSQL lexer, backslash-quote differential scanner, dollar-quote validator, classifier, and readonly walker |
| `qdx.mongo_wire` | `deps/mongo_wire` | 14-type BSON codec, `OP_MSG` framing, URI parser, `SCRAM-SHA-256` helpers |
| `qdx.tls` | `deps/tls` | Audited OpenSSL TLS 1.2/1.3 client & server socket shim (`linear struct TlsConn`) |
| `qdx.core` | `crates/qdx_core` | Core model, `DatabaseDriver` service, policy enforcement, profiles, settings, vault, API keys, exports, DBeaver importer, drafts/history/activity/saved queries, remote store |
| `qdx.pg` | `crates/qdx_pg` | PostgreSQL v3 wire driver with audited TLS, bounded decoders/errors, per-statement `SET LOCAL statement_timeout`, cancel/evict, introspection, `EXPLAIN FORMAT JSON` |
| `qdx.mongo` | `crates/qdx_mongo` | MongoDB driver over `qdx.mongo_wire` with audited TLS, `maxTimeMS`, cross-db/readonly guards, schema sampling |
| `qdx.cli` | `crates/qdx_cli` | CLI parser, subcommands, `table`/`json`/`jsonl`/`csv` formatters, exit codes (`0`/`1`/`2`/`3`), typed confirmation |
| `qdx.mcp` | `crates/qdx_mcp` | Safe-tools-only JSON-RPC 2.0 MCP server (15 tools, 3 resources, `stdio` + Streamable HTTP/TLS) and client installer |
| `qdx.remote` | `crates/qdx_remote` | Remote HTTP/HTTPS API server (pre-verify auth throttling, IPv4/`/64` caps, stale key cache cutoff, TLS SAN checks) and `HttpRemoteConnector` |
| `qdx.ui` | `crates/qdx_ui` | Desktop workbench on Blood's `ui` packages: palette, model, keyboard actions and primitives, and the three-zone views (sidebar, query pane, results grid, inspector, staged-edit bar) with headless tests |
| `qdx` | `crates/qdx` | Root executable (`qdx.main`) |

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

## Notes

- All 7 security audit-round invariants from `qdx/AGENTS.md` are documented in [AGENTS.md](AGENTS.md).
- Blood `0.0.21` refuses keg-only Homebrew paths; OpenSSL is linked from `/opt/homebrew/include` and `/opt/homebrew/lib` (OpenSSL 4.1.1 on this machine).
- All 373 workspace tests pass (`blood test`), and the native headless binary builds to ~2.7 MB on macOS arm64.
