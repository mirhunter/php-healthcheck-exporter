# AGENTS.md

Guidance for AI coding agents (and humans) working in this repo. For user-facing setup
and configuration, see `README.md`.

## What this is

A dependency-free, Prometheus-style health check exporter in PHP: one code file
(`metrics.php`) plus one config file (`exporter.ini.php`, in practice required because with no
`ALLOW_IPS` every web request is a 403). It is dropped into an existing website's webroot and
scraped over HTTP(S). It reports the PHP version plus optional MySQL / PostgreSQL / Redis /
POP3 / IMAP / SMTP / HTTP(S) checks with per-check up/down and timing, behind an IP allow list. `?format=json` returns the same data as literal `true`/`false`.

## Layout

```
 File                        Role
 --------------------------  ------------------------------------------------------
 metrics.php                 The whole exporter (the only code file)
 exporter.ini.php.example    Config template; real exporter.ini.php is gitignored
 .htaccess                   Apache-only deny rule for the config files
 .gitignore                  Excludes the real exporter.ini.php (credentials)
 README.md                   User documentation
 AGENTS.md                   This file
 tests/run.php               Dependency-free test suite: php tests/run.php
```

## Design constraints (don't break these)

- **One code file (`metrics.php`) plus its config file; no Composer, no extensions beyond
  `mysqli` (MySQL check only) and `pgsql` (PostgreSQL check only)**, each optional and
  reported by name in the log when missing. Don't add more code files or dependencies, and
  don't describe it as "single file" (it is always at least two files to deploy). The point is
  that it can be dropped into any webroot. PHP 7.4+ compatible
  syntax; no `match`, enums, readonly, or other 8.x-only features.
- **Config is a PHP file that `return`s an array** (`exporter.ini.php`), loaded with
  `include` from an absolute path. It must render blank if requested by URL, so keep it
  free of any output. Lookup order: `$HEALTHCHECK_CONFIG`, `/etc/healthcheck/exporter.ini.php`,
  then beside `metrics.php`. Env vars override the file. Same key names in both.
- **Don't assume the deployment environment.** It may run on bare metal, a VM, shared
  hosting, IIS or in a container, behind any proxy/CDN or none, with Apache or nginx. No
  Docker/Traefik/Linux-only assumptions in code or docs: avoid hard-coded POSIX paths without
  an override (`HEALTHCHECK_CONFIG`), and guard POSIX-only calls (e.g. `fileperms`) with
  `DIRECTORY_SEPARATOR`. Examples in docs should name the generic case, not one stack.
- **Fail closed.** Empty or missing `ALLOW_IPS` means every web request gets 403, before
  any check runs. A broken config is logged and treated as empty. CLI is exempt from the
  allow list. Don't add a default that opens access.
- **Allow list uses `REMOTE_ADDR` by default.** A forwarded header is trusted ONLY when
  `REMOTE_ADDR` is in `TRUSTED_PROXIES` (empty by default), read right to left skipping
  trusted proxies (see `client_ip()`). Keep it fail-closed: malformed header, >32 hops, bad
  `PROXY_HEADER`, or a `/0` trusted entry must never widen access, and never fall back to the
  proxy's own IP on a malformed header. Don't read forwarded headers anywhere else.
- **Never put failure reasons or credentials in the response.** Errors go to
  `error_log()`; the output only has numbers and the PHP version.
- **Checks are off unless their `CHECK_*` toggle is truthy**, and each has its own
  timeout (`CHECK_TIMEOUT`). A check must catch its own errors and report `up=0`, never
  abort the whole scrape.
- **MySQL TLS verification must use the `MYSQLI_CLIENT_SSL_VERIFY_SERVER_CERT` connect flag.**
  Tested: `mysqli::options(MYSQLI_OPT_SSL_VERIFY_SERVER_CERT, ...)` silently did NOT verify
  (it accepted an untrusted self-signed cert), and with a CA set mysqlnd verifies regardless
  of flags, so encrypt-only mode (`MYSQL_SSL_VERIFY=0`) passes no CA. Keep the post-connect
  `Ssl_cipher` check so a plaintext/socket connection can't pass as TLS.
- **PostgreSQL goes through ext-pgsql, never a hand-rolled protocol client.** Quote every value
  into the libpq connection string (`pg_quote`) so a password can't inject settings. TLS means
  `sslmode=verify-full` with `sslrootcert` (a CA file, else `system`); `POSTGRES_SSL_VERIFY=0`
  is `require`. Keep the post-connect `pg_stat_ssl` check so a socket/plaintext session can't
  pass as TLS, and keep the query async + deadline-bound (libpq has no query timeout).
- **The HTTP check is our own bounded HTTP/1.0 client, and its URL is config only.** Never build
  it from request data. Keep: http/https only, no credentials, ASCII-printable with no spaces
  (blocks request-line and Host-header injection), **no redirect following** (a 3xx is judged
  like any status), headers capped at 100 lines and body at 64 KB, everything under the check
  deadline, and body/headers read only when `HTTP_EXPECT_BODY` is set. Never log or echo the URL,
  path, query or anything the server sent (only the numeric status). TLS verifies chain and host
  name unless `HTTP_SSL_VERIFY` is off.
- **Redis uses our own RESP client (no phpredis).** Keep it minimal: PING/AUTH/SELECT/
  GETRANGE/SET/DEL only, which is exactly what the README's least-privilege ACL grants (no
  EVAL, ACLs often disable it; adding a command means updating that ACL), every argument a length-prefixed
  bulk string, replies bounded (4 KB cap) with a deadline, and the deadline refreshed PER
  COMMAND (`redis_cmd`), because `check_deadline()` is one shared static that `open_socket()`
  resets. Don't reintroduce a plain `GET` for the cache value (an oversized/planted value
  would throw mid-reply and desync the connection); `GETRANGE 0 4095` can't.
- **The result cache must stay fail-open and treat its contents as untrusted.** Any Redis
  problem means "run the checks live"; any entry that isn't exactly the expected shape is a
  miss, never an error. It is used only when `REDIS_HOST` is set explicitly and
  `CACHE_TTL > 0`, uses its own short `CACHE_TIMEOUT`, and is reached only after the allow
  list. Never store credentials, hosts or error text in it; keep `CACHE_SECRET` HMAC
  verification (`hash_equals`) strict, and keep the cache KEY and the `certs` expiries inside the signed string
  (`cache_canonical`), or an entry signed for one site can be replayed under another's key. A cache hit can mask an outage for up to the TTL; say
  so in docs.
- Mail checks read the greeting only (SMTP also EHLO). No authentication, no mail sent.
  `*_TLS` means implicit TLS with certificate verification; `*_STARTTLS` upgrades a plain port
  and they are mutually exclusive. STARTTLS must stay strict: the server must offer it, a refusal
  or failed handshake fails the check (never fall back to plaintext), the chain AND host name are
  verified, and `starttls_upgrade()` refuses if any plaintext is already buffered (injection).
  The post-TLS command (EHLO/NOOP/QUIT) proves the encrypted channel works; don't remove it.

## Output contract

Prometheus text format (the default). Keep these names and types stable; dashboards and
alerts depend on them:

```
 php_info{version}                     gauge, always 1
 healthcheck_up{check}                 gauge, 1 = ok / 0 = failed   (enabled checks only)
 healthcheck_duration_seconds{check}   gauge, seconds, also for failures
 healthcheck_tls_cert_expiry_seconds{check}  gauge, seconds to cert expiry (checks that used TLS and passed)
 healthcheck_scrape_duration_seconds   gauge, total
 healthcheck_cache_available           gauge, 1/0  (only when the result cache is configured)
 healthcheck_cache_hit                 gauge, 1/0  (served from cache)
 healthcheck_cache_age_seconds         gauge, age of the served results (0 when live)
```

`check` is one of `mysql`, `postgres`, `pop3`, `imap`, `smtp`, `redis`, `http`. The JSON `cache` block mirrors the
cache gauges. JSON view (`?format=json`) mirrors it:
`php_version`, top-level `healthy`, `services.<name>.healthy` (boolean),
`services.<name>.duration_seconds`, optional `services.<name>.tls_cert_expires_in_seconds`,
`scrape_duration_seconds`. HTTP status stays 200 even
when a service is down. Prometheus can't ingest booleans, so don't change the text format
to `true`/`false`.

## Gotchas

- **Never write `?>` inside a `//` comment** in PHP files here; it ends PHP mode (this
  caused a real parse error once). Applies to `metrics.php` and the example config.
- Anything read from a backend (banners, DB errors) is untrusted: log it only via
  `log_safe()`, never echo it in the response. Reply reads must stay bounded (line cap +
  `check_deadline()`); don't add an unbounded read loop.
- Every response path (200 text, JSON, 403) calls `harden_headers()`; keep it that way.
  `display_errors` stays off.
- `exporter.ini.php.example` contains only the placeholder `change-me`. Don't put real
  hosts, credentials or tokens in anything tracked by git.
- The real `exporter.ini.php` is gitignored on purpose. Don't `git add -f` it.
- Keep `README.md` in sync when you add or change a setting, metric, or behaviour.
  Tables in docs are drawn as ASCII grids in fenced blocks, wrapped to <=100 columns.

## Testing

**Run `php tests/run.php` before every commit** (about 20s, `--filter=NAME` for one section).
It needs only the `php` CLI. Any behaviour change gets a test in it, and a security-relevant
rule needs a test that FAILS if the rule is broken (prove it by temporarily breaking the rule).
Rules for the test script itself:

- It stays dependency-free and refuses to run unless `PHP_SAPI === 'cli'` (the repo may be
  copied whole into a webroot).
- Isolation: every server gets `HEALTHCHECK_CONFIG` pointed at a nonexistent file by default and
  a minimal environment, so nothing on the host changes results. No real credentials in it.
- Assert preconditions so a test can't pass vacuously (a "forgery rejected" check is
  meaningless if nothing was planted). Fake servers signal readiness with a file, never by
  connecting, because the tests count connections exactly.
- Not covered by it (check by hand, or extend it): TLS to MySQL/Redis/mail, real servers. The
  Postgres server and TLS tests run only when `TEST_POSTGRES_*` is set (see README).

Manual recipes (the suite does all of this already):

```bash
php -l metrics.php && php -l exporter.ini.php.example

# CLI run (allow list is skipped on CLI)
CHECK_SMTP=1 SMTP_HOST=127.0.0.1 php metrics.php

# Real HTTP, including the allow list (REMOTE_ADDR is the client IP)
ALLOW_IPS=127.0.0.1 CHECK_SMTP=1 SMTP_HOST=127.0.0.1 php -S 127.0.0.1:9099 metrics.php
curl --noproxy '*' http://127.0.0.1:9099/                  # Prometheus text
curl --noproxy '*' 'http://127.0.0.1:9099/?format=json'    # true/false view
```

When changing the allow list or CIDR matching, test both IPv4 (`127.0.0.1`) and IPv6
(`php -S '[::1]:PORT'`), an IP outside the list (expect 403), and an empty list (403).
When touching config loading, test: file beside the script, env override, a config with a
syntax error (expect 403 + a log line, no crash), and fetching `exporter.ini.php` over
HTTP (expect blank or 403, never contents).

Failure paths matter as much as success: confirm a refused connection and a timeout give
`up=0` with a sane duration, and that other checks still run.

## Secrets

This repo must never contain a real credential. Before committing, sweep the diff for
passwords, tokens and private keys (a keyword grep alone misses secrets in prose, so read
the diff). Credentials for any local test stack (throwaway DB, mail catcher) live in that
stack's own files, never in this repo.

## Commits

Small, focused commits with an imperative subject. Credentials for pushing come from the
developer's own git host auth; don't embed tokens in remotes, scripts or docs.
