# Blood 0.0.21 Reference Cheat Sheet (`qdx-blood`)

Extracted directly from `blood 0.0.21 (#6a1e4800)` installed at `~/.blood/toolchains/v0.0.21`.
Before guessing any std/pkg symbol, check it with:
- `blood guide <topic>` (`overview`, `std`, `language`, `ownership`, `effects`, `bytes`, `packages`, `concurrency`, `testing`, `ui`, `perf`, `ffi`, `style`, `naming`, `traps`)
- `rg -i 'WORD' ~/.blood/toolchains/v0.0.21/share/skill/std.sig`
- `rg -i 'WORD' ~/.blood/toolchains/v0.0.21/share/skill/pkg.sig`

## 5 Core Laws
1. **Ownership:** Params borrow by default; `mut x: T` / `move x: T` with call-site `f(mut x)` / `f(move x)`. `let` is mutable by default (NO `let mut`).
2. **Length:** `.len()` (method), NOT `.len`.
3. **Failures:** `fn f() -> T needs { S } fails { E }`. Propagate with `?` or `??`. Handle with `try { f()? } catch { E { .. } => .. }`. `test "name" { ... }` omits `fails`.
4. **Effects:** `provide { std.sys.Host } { ... }` at root (`std.os.Libc` is separate from `Host`).
5. **Syntax:**
   - NO `/* */` comments — use `//` or `///`.
   - NO `::` — use `.` everywhere (`Shape.Dot`, `std.Vec.new()`).
   - NO imports — only `@prelude` items are bare; qualify `std.*`, `bind.*`, `cli.*`, `abi.*`.
   - `if x is .Some(v)` pattern check; `.Some(v)` / `.None` for enum variants.
   - String interpolation: `"$x ${expr}"`. Raw strings: `r#"..."#`.
   - Tail expressions return values.
   - `@derive(Copy)`, `@derive(std.Json)`, `@derive(bind.Pack)`.
   - `continue(..)` passes all loop state variables; `loop` needs `break`/`return`.
   - Reserved keywords include `region`, `recur`, `test` (escape with `r#region`, `r#test`).
   - Numeric literals need type annotation or suffix (`let x: u64 = 5`, `5u64`, `0i64`, `1u8`).
   - No `as` casts — use `.to_u8()`, `.to_i64()`, `.to_u64()`, `.to_f64()`.
   - Integer `+ - *` and unary `-` trap on overflow (`@overflow(wrap)` wraps).

## Key `std` Types & Functions
- `str` / `std.text`: `.len()`, `.byte(i)`, `.is_empty()`, `.starts_with(s)`, `.ends_with(s)`, `.contains(s)`, `.find(s)` / `.find_from(s, i)` (fails `{ NotFound }`), `mut .push(s)`, `.trim()`, `.split(s) -> Vec<str>`, `.lines()`, `.replace(a, b)`, `s[a..b] -> view str` (traps on non-UTF-8 boundary), `.chars()`, `.floor_char_boundary(i)`. `std.text.join(v, sep)`, `std.text.from_utf8(vec)`, `std.text.from_utf8_slice(bytes)`.
- `std.bytes.Bytes`: `Bytes.new()`, `Bytes.with_capacity(n)`, `.len()`, `.view_of() -> [u8]`, `mut .push_byte(u8)`, `mut .push_str(str)`, `mut .push_bytes([u8])`, `mut .push_u32_le/be`, `mut .push_u64_le/be`, `.to_str() -> str fails { Malformed }`, `Bytes.into_vec(move b) -> Vec<u8>`.
- `Vec<T>` (prelude): `Vec.new<T>()`, `.len()`, `.is_empty()`, `mut .push(move x)`, `mut .pop() -> T fails { NotFound }`, `.get(i) -> T fails { NotFound }`, `.get_view(i) -> Option<view T>`, `.view_of() -> [T]`, `.clear()`. `v[i]` traps on OOB.
- `Map<K, V>` & `Set<T>` (prelude; `std.OrderedMap<K, V>` for insertion order preserved across remove; `std.SecureMap<K, V>` for DoS-safe hashing on untrusted keys).
- `Option<T>` (`.Some(v)`, `.None`), `Result<T, E>`.
- `std.num`: `parse_u64`, `parse_i64`, `parse_f64`, `min`, `max`, `clamp`.
- `std.json`: `@derive(std.Json)`, `encode<T>(v) -> str`, `decode<T>(s) -> T fails { std.json.Bad }`, `Cursor.new([u8])`.
- `std.sys.Fs`: `read_text`, `read`, `write`, `list`, `exists`, `make_dir_all`, `open`, `close` (fails `{ std.sys.IoError }`).
- `std.sys.Stdio`: `read_in(mut b)`, `write_out([u8])`, `eprintln(str)`.
- `std.sys.Env`: `var(str) -> Option<str>`, `arg(u64) -> Option<str>`.
- `std.crypto`: `AesGcmKey`, `aes_gcm_seal`, `aes_gcm_open`, `Blake2b`, etc. (see `std.sig`).

## First-Party Packages Available (`pkg.sig`)
- `pg` (PostgreSQL client with `SslMode { Disable, Prefer, Require, VerifyFull }`, `Config.from_url`, `linear struct Conn`)
- `pool` (bounded resource pools)
- `http`, `http.tls` (HTTP/1.1 & HTTP/2, routing, SSE, WebSockets)
- `tls`, `tls.io` (TLS 1.3 — **NOTE: Blood docs warn native TLS is unaudited!**)
- `jsonrpc` (JSON-RPC 2.0 messages, clients, servers)
- `toml`, `yaml`, `csv`, `xml`
- `ratelimit`, `schedule`, `time`, `regex`, `log`, `config`, `diff`, `fuzzy`
- `ui`, `ui.app`, `ui.desktop`, `ui.inbox` (native macOS/Linux/Windows GPU UI)

## Package & Workspace Layout
- `workspace.blood`: `Workspace { members: ["deps/crypto", ...] }`
- `package.blood`:
  ```blood
  Package {
      name: "qdx.core"
      deps: [ Dep { name: "qdx.crypto", source: .Path { path: "../../deps/crypto" } } ]
  }
  ```
- Tests go in sibling `foo_tests.blood` or inline `test "desc" { ... }`.
- C FFI requires `ffi: Ffi { symbols: [...], macos: Link { c_sources: [...], include_dirs: [...], libs: [...], lib_dirs: [...], frameworks: [...] } }` in `package.blood`.
- **Important Blood 0.0.21 FFI rule:** Blood refuses keg-only paths like `/opt/homebrew/opt/openssl@3/include`. Only `/opt/homebrew/include` and `/opt/homebrew/lib` are allowed (on this machine those point to OpenSSL 4.1.1).
- **Important consumer rule:** Packages depending on `qdx.crypto` (or any FFI dep) must declare `Dep { name: "qdx.crypto", source: .Path { path: "../../deps/crypto" }, allow_ffi: true }` and `provide { qdx.crypto.Openssl } { ... }` at roots.
- **No destructors in Blood:** `SecretString.wipe` must be called explicitly (uses `std.text.zeroize`).
- **Keep batches fast:** Rely on `blood --json check && blood test` directly; avoid creating extra temp scratch workspaces or standalone C harnesses unless diagnosing a compiler error.

## Verification Commands
```sh
export PATH="$HOME/.blood/bin:$PATH"
blood --json check
blood test
blood build <entry> -o <out>
```
