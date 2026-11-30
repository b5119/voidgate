# voidgate — agent & contributor notes

DNS sinkhole ad blocker with per-device/per-network policies. Rust, single
crate (`src/lib.rs` + `src/main.rs`), tokio + hickory-proto + rusqlite.

## Repository layout

- `src/config/` — YAML load, defaults, `AppConfig::validate`, warnings.
- `src/blocklists/` — list parsing, `store` (label-boundary matching), `cache`.
- `src/policy/` — `PolicyEngine::resolve` and `policy::decide`.
- `src/resolver/` — upstream forwarding (UDP; TCP on `TC`).
- `src/handler/` — per-query pipeline (`AppState`, `handle_query`).
- `src/server/` — UDP/TCP listeners, SIGHUP reload, refresh timer.
- `src/storage/` — SQLite query log (writer thread) and `stats` queries.
- `src/cli/` — subcommands and exit-code mapping.
- `tests/` — integration tests (loopback only, never the real network).
- `README.md` — user-facing docs; `config.example.yaml` — annotated template.
- `.github/workflows/ci.yml` — runs the three gates on push and PR.

## Build and gates

Every milestone must pass all three gates before committing:

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Commit messages follow `M<n>: <topic>` (one milestone per commit). Work one
milestone at a time and stop for review after each.

## Conventions

- `unwrap_used` and `expect_used` are denied by `[lints.clippy]`; tests opt out
  with a crate-level `#![allow(clippy::unwrap_used, clippy::expect_used)]`.
- `missing_docs` is warned; every public item needs a doc comment.
- No hardcoded tunables: timeouts, caps, TTLs, and intervals live in
  `config.yaml` (see `config.example.yaml`).
- Integration tests never touch the real network: loopback listeners only.
- Config validation (`AppConfig::validate`) is the only place refs/names are
  checked; later modules may assume a validated `AppConfig`.

## Query decision rules (M3)

Client resolution (`PolicyEngine::resolve`) then domain decision
(`policy::decide`) follow these rules, in order:

1. **Client → policy**: CIDR longest-prefix match, `/32` and `/128` included.
   Equal-length ties cannot occur because duplicate `match` entries are a
   config error. A client matching nothing gets `default_policy`.
2. **Precedence**: `allow > deny > blocklist > forward`, per client policy.
3. **Allow beats deny at any specificity**: `allow: example.com` +
   `deny: a.example.com` → `Allowed` for `a.example.com`. Specificity never
   outranks the tier order.
4. **Subdomain matching is label-boundary only** (no `ends_with`): an entry
   `ads.com` matches `ads.com` and `sub.ads.com`, but never `notads.com`.
   The same walk applies to blocklist entries, allow entries, and deny entries.
5. **The bare TLD never matches**: a candidate is only tested if a label
   remains after it, so an entry `com` matches nothing, and a single-label
   query (`localhost`) never matches. A poisoned `com` entry cannot block
   `example.com`.
6. **IPv4-mapped IPv6 is canonicalised on both sides**: clients like
   `::ffff:10.0.0.1` are matched as `10.0.0.1`, and a mapped CIDR is rewritten
   (`::ffff:10.0.0.0/104` → `10.0.0.0/8`), so no client dodges a rule by using
   the mapped form, and only one spelling of an address needs a rule. This
   includes `server.allowed_clients`, so a dual-stack `::` listener accepts
   IPv4 clients listed by IPv4 CIDR.
7. **Domain normalisation happens once, at the handler boundary** (lowercase,
   strip trailing dot). `decide` assumes normalised input: it never panics on
   anything else, but uppercase or dotted input simply fails to match the
   allow/deny sets. Note the blocklist store itself is case-insensitive, so
   unnormalised input can still hit a blocklist — pass normalised names.
8. **Allow/deny entries are normalised at load**: lowercased, leading `*.`
   stripped, trailing dots stripped, blanks dropped. `"*.Example.COM."` and
   `example.com` behave identically. Unicode entries are converted to
   punycode, and queried names are matched in their `xn--` form.
9. **`Blocked { list }` names the first list that matched**, in policy/config
   order — stable for the query log.
10. **An empty or malformed domain never matches**: it falls through to
    `Forward` rather than panicking.
11. **CNAME targets are judged like queried names** for `Forward` decisions
    only (`server.block_cname_cloaking`). An `Allowed` query is never inspected.
12. **Policies may only reference declared blocklists**; a reference to an
    undeclared list is rejected by config validation
    (`ConfigError::UnknownBlocklist`), so the engine can never consult a
    missing list.

## Listeners (M5c)

UDP and TCP share one port. Behaviour that is easy to get wrong:

- **TCP connection ACL is enforced at accept**, not per query: a client
  outside `server.allowed_clients` has its connection closed immediately,
  with no read and no reply, for *both* `acl_action` values (`drop` and
  `refuse`). The UDP `refuse` reply has no TCP analogue; TCP clients get a
  plain close.
- **TCP framing is RFC 1035**: a 2-byte big-endian length prefix, then the
  message. A connection may carry up to `tcp_max_queries_per_conn` sequential
  queries; `tcp_idle_timeout_ms` bounds every read (initial and mid-frame), and
  a zero-length frame closes the connection.
- **The two concurrency caps are distinct**: `max_inflight` bounds listener
  work (UDP packets accepted / TCP connections open), while
  `max_upstream_inflight` bounds resolver calls. A sinkholed or ACL-refused
  query never consumes an upstream permit; when upstream permits are
  exhausted a forward gets an immediate SERVFAIL.
- **`TC`-over-TCP fallback is client-driven**: a truncated UDP answer is
  returned as-is to a UDP client, but a TCP client's truncated answer is
  retried upstream over TCP within the same overall deadline, yielding the
  full reply.

## CLI (M6)

`voidgate run | update-lists | stats | check-config`, all sharing the global
`--config <path>` flag (default `config.yaml`).

- **Exit codes**: `0` ok, `1` config/usage error (including a missing query
  log or `--since` typo), `2` runtime error. Errors are one line plus an
  actionable `hint:` — never a Rust debug dump. clap usage errors are
  remapped from clap's default `2` to `1`; `--help`/`--version` stay `0`.
- **stdout is data, stderr is logs**: `tracing` writes to stderr, so
  `update-lists` reports, `stats` tables, and `stats --json` never mix with
  warnings. `stats --json` is parsed by `serde_yaml_ng` in tests (JSON is a
  YAML subset) — keep it valid JSON.
- **`stats` is strictly read-only**: it opens the database with
  `SQLITE_OPEN_READ_ONLY` and checks `db_path.exists()` first, so it never
  creates the file. `--since` accepts `s`/`m`/`h`/`d` windows; `--top`
  defaults to 10. Every action is listed even at zero count.
- **`check-config`** loads and validates only — no sockets, no database — and
  prints warnings plus `config OK: <path>` to stdout.

