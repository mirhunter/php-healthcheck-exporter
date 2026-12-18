# PHP Health Check Exporter

A small Prometheus-style exporter written in PHP: one script (`metrics.php`) plus one config
file (`exporter.ini.php`). Drop the two into an existing website and Prometheus can scrape it
over normal HTTP(S) on port 80/443. It reports the PHP version plus optional, individually
toggled connectivity checks for MySQL, PostgreSQL, Redis, POP3, IMAP, SMTP and an HTTP(S) URL,
along with how long each check took.

- Two files to deploy: the script and its config. In practice the config is required: with no
  `ALLOW_IPS` every web request gets a `403`, so at minimum it sets that and the checks you
  want. (Settings can come from environment variables instead, where your web server passes
  them.) No Composer, no dependencies (the Redis support is a small built-in client, no
  phpredis needed).
- Optional Redis result cache: when Redis is configured, results are cached for a few seconds
  so extra scrapers or clients can't hammer the real services (see Result caching).
- Requires PHP 7.4+ (tested on 8.3). The MySQL check needs the `mysqli`
  extension and the PostgreSQL check needs the `pgsql` extension; neither is needed otherwise.
- Output is the Prometheus text exposition format (`text/plain; version=0.0.4`).
- Access is restricted by an IP allow list. It fails closed: with no allow list,
  web requests get `403`.

## Files

| File | Purpose |
|---|---|
| `metrics.php` | The exporter. This is the endpoint Prometheus scrapes. |
| `exporter.ini.php.example` | Config template. Copy to `exporter.ini.php` and edit. |
| `.htaccess` | Apache only: denies direct requests for the config files (defence in depth). |
| `.gitignore` | Keeps the real `exporter.ini.php` (credentials) out of git. |
| `tests/run.php` | Test suite: `php tests/run.php` (see Testing). Not needed on a server. |

## Quick start

1. Copy `metrics.php` (and `.htaccess` on Apache) into the website's webroot.
2. Create the config beside it:

   ```bash
   cp exporter.ini.php.example exporter.ini.php
   chmod 640 exporter.ini.php        # readable by the web user only
   ```
3. Edit `exporter.ini.php`: set `ALLOW_IPS` to your Prometheus server and turn on the
   checks you want.
4. Test it:

   ```bash
   curl https://www.example.com/metrics.php
   ```

## Configuration

Settings are read from, in order of precedence:

1. Environment variables (handy for the CLI and for PHP-FPM `env[...]` / `SetEnv` / `fastcgi_param`)
2. The config file
3. Built-in defaults

The config file is a PHP file that returns an array (see `exporter.ini.php.example`).
It is looked up at:

1. `$HEALTHCHECK_CONFIG`, if set (and only that path)
2. `/etc/healthcheck/exporter.ini.php`
3. `exporter.ini.php` in the same directory as `metrics.php`

Because it is PHP, requesting it by URL renders a blank page, which is why it is
named `.ini.php` and is loaded with `include`. A config that is missing, has a syntax
error, or does not return an array is logged to the PHP error log and treated as empty
(so `ALLOW_IPS` is empty and web requests get `403`).

### Keys

```
 Key              Default      Meaning
 ---------------  -----------  ---------------------------------------------------
 ALLOW_IPS        (empty)      IPs/CIDRs (v4 or v6) allowed to fetch metrics, comma
                               or space separated. Empty = everyone gets 403.
 TRUSTED_PROXIES  (empty)      IPs/CIDRs of your reverse proxies/CDN. Only these may tell
                               us the client address via a header. Empty = never.
 PROXY_HEADER     X-Forwarded- Header carrying the client IP when behind a trusted
                  For          proxy (e.g. CF-Connecting-IP, X-Real-IP).
 CHECK_TIMEOUT    5            Per-check timeout in seconds (1-60; larger values are capped).

 CHECK_MYSQL      off          1/true/yes/on enables the check.
 MYSQL_HOST       127.0.0.1
 MYSQL_PORT       3306
 MYSQL_USER
 MYSQL_PASS
 MYSQL_DB         (none)
 MYSQL_TLS        off          1 = require an encrypted connection and verify the server.
 MYSQL_SSL_CA     (system)     CA bundle file used to verify the server certificate;
                               without it the system trust store is used.
 MYSQL_SSL_VERIFY 1            0/false/no/off = encrypt only, don't verify (any CA is then
                               ignored). Any other value keeps verification on.

 CHECK_POSTGRES   off          1/true/yes/on enables the check (needs the pgsql extension).
 POSTGRES_HOST    127.0.0.1    Not "localhost" with POSTGRES_TLS (that is a unix socket).
 POSTGRES_PORT    5432
 POSTGRES_USER
 POSTGRES_PASS
 POSTGRES_DB      postgres     Database to connect to (libpq would default to the user name).
 POSTGRES_TLS     off          1 = require an encrypted connection and verify the server
                               (certificate chain and host name, like sslmode=verify-full).
 POSTGRES_SSL_CA  (system)     CA file for the server certificate. Without it libpq 16+ uses
                               the system trust store; older libpq needs this set.
 POSTGRES_SSL_VERIFY 1         0/false/no/off = encrypt only, don't verify (sslmode=require).

 CHECK_REDIS      off          Check Redis (AUTH, optional SELECT, then PING).
 REDIS_HOST       127.0.0.1    Setting this explicitly ALSO turns on the result cache.
 REDIS_PORT       6379
 REDIS_USER       (none)       ACL username (Redis 6+); omit for a password-only server.
 REDIS_PASS       (none)       Password.
 REDIS_DB         0            Logical database to SELECT.
 REDIS_TLS        off          1 = TLS with certificate and hostname verification.
 REDIS_SSL_CA     (system)     CA bundle file for REDIS_TLS (private CA / self-signed).
 CACHE_TTL        15           Seconds to cache results in Redis; 0 = cache off. Set it a
                               little below your Prometheus scrape_interval.
 CACHE_TIMEOUT    1            Seconds for cache connect/commands. Separate from
                               CHECK_TIMEOUT so a dead Redis can't stall every scrape.
 CACHE_SECRET     (none)       If set, cache entries are HMAC-signed and any unsigned or
                               forged entry is ignored. Same value on every web node.
 REDIS_PREFIX     healthcheck: Key prefix (letters, digits and : _ . - only).

 CHECK_SMTP       off
 SMTP_HOST        127.0.0.1
 SMTP_PORT        25
 SMTP_TLS         off          1 = implicit TLS (port 465)
 SMTP_STARTTLS    off          1 = upgrade a plain port (587) with STARTTLS; not with SMTP_TLS.
 SMTP_EHLO        (hostname)   Name announced in EHLO; set it to avoid sending this
                               machine's real hostname to the mail server.

 CHECK_IMAP       off
 IMAP_HOST        127.0.0.1
 IMAP_PORT        143
 IMAP_TLS         off          1 = implicit TLS (port 993)
 IMAP_STARTTLS    off          1 = upgrade a plain port (143) with STARTTLS; not with IMAP_TLS.

 CHECK_POP3       off
 POP3_HOST        127.0.0.1
 POP3_PORT        110
 POP3_TLS         off          1 = implicit TLS (port 995)
 POP3_STARTTLS    off          1 = upgrade a plain port (110) with STLS; not with POP3_TLS.

 CHECK_HTTP       off          Request one URL and judge the status (and optionally the body).
 HTTP_URL         (required)   http:// or https:// only. No credentials, no redirects followed.
 HTTP_METHOD      GET          GET or HEAD.
 HTTP_EXPECT_STATUS 200-299    Accepted status codes: numbers and ranges, e.g. 200,301-302.
 HTTP_EXPECT_BODY (none)       Text that must appear in the first 64 KB of the body (GET only).
 HTTP_SSL_CA      (system)     CA bundle file for an https URL (private CA).
 HTTP_SSL_VERIFY  1            0/false/no/off = encrypt only, don't verify (https only).
```

Each check is off unless its `CHECK_*` toggle is truthy.

## Metrics

```
php_info{version="8.3.6"} 1
healthcheck_up{check="smtp"} 1
healthcheck_duration_seconds{check="smtp"} 0.062446
healthcheck_scrape_duration_seconds 0.062682
```

```
 Metric                                  Type   Meaning
 --------------------------------------  -----  ---------------------------------
 php_info{version}                       gauge  PHP version of the runtime (always 1)
 healthcheck_up{check}                   gauge  1 = check passed, 0 = failed
 healthcheck_duration_seconds{check}     gauge  Seconds the check took (also
                                                recorded for failures/timeouts)
 healthcheck_tls_cert_expiry_seconds{check}
                                         gauge  Seconds until the TLS certificate the
                                                check saw expires (only for checks that
                                                used TLS and passed)
 healthcheck_scrape_duration_seconds     gauge  Total time for all enabled checks
```

`healthcheck_up` and `healthcheck_duration_seconds` only appear for enabled checks.
`healthcheck_tls_cert_expiry_seconds` appears for the mail checks (`*_TLS` or `*_STARTTLS`),
HTTP (`https://` URLs), Redis (`REDIS_TLS`) and MySQL (`MYSQL_TLS`, from the server's
`Ssl_server_not_after`) when they pass. PostgreSQL is not covered: libpq does not expose the
server certificate. In the JSON view it is `services.<name>.tls_cert_expires_in_seconds`. A
cached response reports the remaining time correctly, because the cache stores the absolute
expiry time. Expired or untrusted certificates fail the check outright (verification is on),
so this metric is the early warning.
`check` is one of `mysql`, `postgres`, `pop3`, `imap`, `smtp`, `redis`, `http`. When the
result cache is
configured, three more gauges are added: `healthcheck_cache_available` (1 if Redis was
reachable for the cache), `healthcheck_cache_hit` (1 if this response came from the cache)
and `healthcheck_cache_age_seconds` (age of the results; 0 when they ran live). Failure
reasons are written to the
PHP error log, not exposed in the metrics.

## Result caching (Redis)

Every allowed request normally opens real connections to every enabled backend. If Redis is
configured, the results are cached for `CACHE_TTL` seconds, so a second Prometheus (HA pair),
a manual `curl`, or a runaway client gets the cached answer and the backends are hit about
once per TTL.

- **Turning it on.** Set `REDIS_HOST` explicitly (it is never used just because a Redis
  happens to exist on localhost). `CACHE_TTL=0` turns it off. `CHECK_REDIS` is independent:
  you can cache without monitoring Redis, and to monitor a Redis *without* writing cache
  keys into it, set `CACHE_TTL=0` (with `REDIS_HOST` set, small keys with a TTL are
  otherwise written to it). Keep it
  to a dedicated Redis, or at least a dedicated `REDIS_DB` and `REDIS_PREFIX`, and require
  a password.
- **Choosing the TTL.** Prometheus's own defaults are `scrape_interval: 1m` and
  `scrape_timeout: 10s`; its sample config uses 15s. Keep `CACHE_TTL` a bit below your
  scrape interval: at or above it, a scraper can receive the same sample twice. The default
  is 15s. The cost is detection latency: **an outage can be masked for up to `CACHE_TTL`
  seconds** (`healthcheck_cache_age_seconds` tells you how old a response is).
- **Fails open.** If Redis is down, slow or returns anything unexpected, the checks simply
  run live and `healthcheck_cache_available` is 0. Cache operations use their own short
  `CACHE_TIMEOUT` (default 1s) so a black-holed Redis costs about a second, not the full
  `CHECK_TIMEOUT`.
- **One run at a time.** On a miss, a short-lived lock lets one request run the checks while
  concurrent requests wait briefly (at most 3s) for its result, so a burst after expiry still
  produces about one set of backend connections. Only allow-listed clients can reach this
  code at all.
- **What is stored.** Only `up`/`down`, durations and a timestamp, under
  `<prefix>v1:<hash of the non-secret endpoint settings>`: no passwords, hosts or error
  text. Changing an endpoint changes the key, so a config change invalidates the cache.
- **Treated as untrusted.** Anything that isn't exactly the expected shape (bad JSON, wrong
  set of checks, values out of range, a timestamp in the future or past the TTL, an oversized
  value) is just a cache miss and is overwritten.
- **Forgery.** Anyone who can write to that Redis can make dead services look healthy, which
  is the main risk of caching in a shared store. Set `CACHE_SECRET` to HMAC-sign entries; an
  unsigned, tampered or wrong-secret entry is then ignored. The signature also covers the
  cache key, so a validly signed entry copied from another site's key (same Redis, same
  secret, same set of checks) is rejected too. Without it, a well-formed forged
  entry is accepted (tested), and a warning is logged once per PHP process. A secret shorter
  than 16 characters is also warned about. Also use `REDIS_PASS`, and `REDIS_TLS=1` for any
  Redis that is not on `127.0.0.1` or a trusted link.
- **Least-privilege Redis user (recommended).** The exporter needs only `PING`, `SELECT`,
  `GETRANGE`, `SET` and `DEL`, on its own key prefix. On Redis 6+:

  ```
  ACL SETUSER hcuser on >a-long-random-password ~healthcheck:* -@all +ping +select +getrange +set +del
  ```

  then set `REDIS_USER=hcuser` and `REDIS_PASS`. Tested: the check, the cache (including the
  lock) and `REDIS_DB` all work under it, while `FLUSHDB`, `KEYS`, `GET`, `CONFIG` and keys
  outside the prefix are refused. Adjust `~healthcheck:*` if you change `REDIS_PREFIX`.
- **Replicas / read-only Redis.** A write error is treated like any cache failure (checks run
  live), so a read-only replica just means no caching.

## JSON view (true/false per service)

Request `metrics.php?format=json` for the same results with literal booleans, handy in a
browser or for simple scripts. Prometheus itself can only ingest numbers, so scrape the
default output (`healthcheck_up` is `1`/`0`) rather than this.

```json
{
    "php_version": "8.3.6",
    "healthy": false,
    "services": {
        "pop3": { "healthy": false, "duration_seconds": 9.8e-5 },
        "smtp": { "healthy": true,  "duration_seconds": 0.046094 }
    },
    "scrape_duration_seconds": 0.046229
}
```

- `services.<name>.healthy` is `true` if that check passed, `false` otherwise.
- Top-level `healthy` is `true` only when every enabled check passed (and `true` when no
  checks are enabled).
- Only enabled checks appear under `services`.
- When the result cache is configured there is also
  `"cache": {"available": true, "hit": false, "age_seconds": 0}`.
- The same IP allow list applies. The HTTP status is always `200`, even when a service is
  down; read the `healthy` fields.

```bash
curl -s 'https://www.example.com/metrics.php?format=json' | jq -e .healthy   # exit 1 if false
```

## What each check does

- **MySQL**: connects with the configured credentials and runs `SELECT 1`. With
  `MYSQL_TLS=1` the connection must be encrypted and the server certificate (chain and
  hostname) is verified; the check then confirms the session really is encrypted
  (`Ssl_cipher`), so it never silently downgrades to plaintext. Connect by hostname or IP
  that matches the certificate, not `localhost` (that is a unix socket, which has no TLS and
  fails the check). A self-signed or private-CA server needs `MYSQL_SSL_CA`.
- **PostgreSQL**: connects with the configured credentials and runs `SELECT 1`, with the
  query itself bounded by `CHECK_TIMEOUT` (libpq alone has no query timeout). The connect
  timeout is rounded up to at least 2 seconds by libpq. With `POSTGRES_TLS=1` the connection
  must be encrypted and verified (`verify-full`), and the check then asks the server
  (`pg_stat_ssl`) whether the session is really encrypted, so a unix-socket or downgraded
  connection fails. Credentials are quoted into the libpq connection string, so special
  characters in the password cannot inject extra settings. The connecting role needs only
  `LOGIN` and `CONNECT` on the database; no table grants. libpq's own environment variables
  and `~/.pgpass` of the web user can still supply defaults you leave unset.
- **Redis**: connects (TLS with verification if `REDIS_TLS=1`), authenticates, selects
  `REDIS_DB` if set, and expects `PONG` to `PING`. It uses its own small client, so no PHP
  Redis extension is needed.
- **HTTP(S)**: sends one request to `HTTP_URL` and passes if the status line is in
  `HTTP_EXPECT_STATUS` (default `200-299`) and, if `HTTP_EXPECT_BODY` is set, that text is in
  the first 64 KB of the body. It is a small built-in HTTP/1.0 client (no curl, no
  extension): it asks for no compression, closes the connection afterwards, and **never follows
  redirects** (a `301` is a failure unless you list it in `HTTP_EXPECT_STATUS`), so a redirect
  can never steer the exporter at another host. For `https://` the certificate chain and host
  name are verified (`HTTP_SSL_CA` for a private CA; `HTTP_SSL_VERIFY=0` to only encrypt) and
  the certificate expiry is reported. The status line is read under `CHECK_TIMEOUT`; headers
  and body are read (bounded: 100 header lines, 64 KB) only when `HTTP_EXPECT_BODY` is set.
  Nothing the server says is ever put in the response. Only the status code is logged.
  - **The URL is trusted config, never request input.** It may point at any host the exporter
    can reach (including internal ones), so keep the config file private. It is validated: only
    `http`/`https`, no `user:pass@`, no spaces, control or non-ASCII characters, a sane host and
    port; anything else fails the check before any connection is made.
  - **No authentication.** Secrets in a query string (`?token=...`) work but are your risk to
    manage; the URL, path and query are never logged or echoed. Prefer an unauthenticated
    health endpoint.
  - **One URL per exporter.** To watch several, deploy the exporter once per site.
- **POP3**: connects and expects a `+OK` greeting, then sends `QUIT`.
- **IMAP**: connects and expects a `* OK` greeting, then sends `LOGOUT`.
- **SMTP**: expects a `220` greeting, sends `EHLO`, expects a `250` reply, then `QUIT`.

The mail checks do not authenticate and never send mail. For TLS use either `*_TLS` (implicit
TLS on 465/993/995) or `*_STARTTLS` (upgrade a plain port: SMTP 587/25, IMAP 143, POP3 110
via `STLS`); they are mutually exclusive. STARTTLS is strict: the server must offer it, the
certificate chain and host name are verified against the system trust store, and any refusal,
missing offer or failed handshake fails the check. It never continues in plaintext. After the
handshake the check repeats one command over the encrypted channel (`EHLO`, `NOOP`, `QUIT`) so
a broken channel is caught. Plaintext bytes glued onto the server's go-ahead reply are
rejected (the STARTTLS injection attack). A private CA must be in the system trust store (or
PHP's `openssl.cafile`).

## Prometheus scrape config

```yaml
scrape_configs:
  - job_name: healthcheck
    scheme: https
    metrics_path: /metrics.php
    static_configs:
      - targets: ['www.example.com']
```

Example alert rules:

```yaml
groups:
  - name: healthcheck
    rules:
      - alert: HealthCheckFailing
        expr: healthcheck_up == 0
        for: 5m
        annotations:
          summary: "{{ $labels.check }} check failing on {{ $labels.instance }}"
      - alert: CertificateExpiringSoon
        expr: healthcheck_tls_cert_expiry_seconds < 14 * 86400
        for: 1h
        annotations:
          summary: "{{ $labels.check }} certificate expires in under 14 days"
      - alert: HealthCheckSlow
        expr: healthcheck_duration_seconds > 2
        for: 10m
```

## Security

- **IP allow list.** `ALLOW_IPS` is matched against the TCP peer address (`REMOTE_ADDR`).
  By default no forwarded header is ever trusted, because clients can forge them. The CLI
  is exempt from the allow list. Behind a reverse proxy or CDN, see the next section.
- **Behind a reverse proxy or CDN (`TRUSTED_PROXIES`, `PROXY_HEADER`).** Behind a proxy,
  `REMOTE_ADDR` is the proxy, so the real client address has to come from a header. That is
  only safe when done carefully, so it is opt-in and works like this:
  - Set `TRUSTED_PROXIES` to the IPs/CIDRs of **your own** proxies (for a CDN, its published
    ranges). A header is read only when the direct peer is in that list; a client that
    connects straight to the origin can never influence it. `/0` entries are ignored, and so
    is any entry whose prefix is not plain digits (e.g. `/abc`); both are logged. The same
    malformed-entry rule applies to `ALLOW_IPS`, so a typo cannot open the list.
  - **Trust the narrowest set possible.** Every address in `TRUSTED_PROXIES` can set the
    header, so a wide range trusts every host in it: any other machine, VM or container in a
    trusted subnet that can reach the exporter directly can send `X-Forwarded-For: <allowed
    ip>` and be let in. (Confirmed in testing with a `/16`; pinning to the proxy's single
    `/32` returned 403.) Prefer exact proxy IPs, and where that isn't possible, also
    firewall the exporter so only the proxy can reach it.
  - `PROXY_HEADER` names the header (default `X-Forwarded-For`; e.g. `CF-Connecting-IP`,
    `X-Real-IP`). Use the one your proxy sets itself, not one a client may also send.
  - The header is read **right to left**, skipping trusted proxies; the first untrusted
    address is the client. Entries a client prepends sit to the left of what your proxy
    appended and are never reached, so `X-Forwarded-For: <allowed ip>` cannot be spoofed.
  - It fails closed: a malformed header (including `ip:port` forms), more than 32 hops, or a
    bad `PROXY_HEADER` name from a trusted proxy is a 403. It never falls back to the proxy's
    own address, which may be allow-listed. A trusted proxy that sends no header is treated
    as the client itself.
  - Then `ALLOW_IPS` holds the real client addresses (e.g. your Prometheus server), not the
    proxy.
  - Make sure the origin is only reachable through the proxy (firewall it to the proxy's
    ranges). If a proxy is in `TRUSTED_PROXIES` but another hop in the chain doesn't set or
    overwrite the header the way you expect, the answer is only as good as that chain.
  - Where your web server has a real-IP module (nginx `realip`, Apache `mod_remoteip`),
    consider using it to set `REMOTE_ADDR` instead; it is widely reviewed. Do not enable both.
- **Fails closed.** Empty or missing `ALLOW_IPS` means `403` for every web request, and
  the check is rejected before any connection to MySQL or the mail servers is made.
- **Credentials.** `MYSQL_PASS` lives in `exporter.ini.php`. Keep it `chmod 640`, owned
  by root and the web group, and never commit it (`.gitignore` already excludes it).
  Prefer `/etc/healthcheck/exporter.ini.php` outside the webroot when you can. A
  world-writable config is refused; a world-readable or group-writable one is served but
  logged as a warning (once per process). A config that exists but cannot be read by the web
  user is treated as broken (403), never skipped in favour of a later path.
- **Plaintext credentials.** Without `MYSQL_TLS` / `REDIS_TLS`, passwords cross the network
  in the clear. A warning is logged (once per process) when a password is set without TLS for
  a host other than localhost / 127.0.0.0/8 / ::1. The password itself is never logged.
- **Least privilege.** Use a dedicated MySQL user that can connect and nothing else;
  `SELECT 1` needs no grants.
- **Config is code.** The config file is executable PHP. Anyone who can write it can run
  code as the web user, the same trust level as being able to edit `metrics.php`.
- **If PHP stops running.** Requesting `exporter.ini.php` returns a blank page only while
  the web server still executes `.php` files. If it ever serves them as plain text, the
  file contents (including the password) are exposed. Keep the MySQL account
  low-privilege, and on nginx add:

  ```nginx
  location ~ ^/exporter\.ini(\.php)?(\.example)?$ { deny all; }
  ```
- Response headers and error text never include credentials; failures go to the error log.
- **Deploy only what's needed.** Copy `metrics.php`, your `exporter.ini.php` and (Apache)
  `.htaccess` into the webroot, not the whole repo. Otherwise `README.md`, `AGENTS.md` and
  `.git/` become web-visible (`tests/run.php` is inert over HTTP, but there's no reason to
  deploy it either). `.htaccess` denies anything starting `exporter.ini` (config, example, and
  backups or editor copies such as `.bak`, `~`, `.swp`), `.gitignore` and `*.md`, but it
  cannot protect `.git/`. nginx and IIS ignore `.htaccess`: delete backup copies of the config
  from the webroot there.
- **Built-in hardening.** `display_errors` is forced off; every response sends
  `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Robots-Tag: noindex` and
  drops `X-Powered-By`. A world-writable config file is refused (logged, then 403), and the
  config path must be a regular file (no URL wrappers).
- **Hostile or broken backends.** Each check has an overall deadline (`CHECK_TIMEOUT`) and
  replies are capped at 100 lines, so a server that drips data forever can't hold a request
  open. Banner and error text is reduced to printable ASCII and truncated (200 chars)
  before it reaches the log, so a backend can't forge log lines.
- **Known gaps.** (1) Without `MYSQL_TLS=1` the MySQL connection is not encrypted, so
  either enable it (with a CA, so the certificate is verified) or only point the check at
  `127.0.0.1`/a trusted segment. `MYSQL_SSL_VERIFY=0` encrypts but does not authenticate the
  server, so it does not stop an active man-in-the-middle. (2) Every
  allowed request opens real connections to every enabled backend, so a fast scrape
  interval or a misbehaving allowed client can hammer them; enable the Redis result cache
  (see Result caching) to bound this.
  (3) The PHP version is exposed in the output by design; the allow list is what protects it.
  (4) `EHLO` sends this server's hostname to the mail server unless `SMTP_EHLO` is set.

## Deployment environments

Nothing here assumes containers, a particular web server, or a particular proxy. Only two
things vary between environments: where the config lives, and what address the exporter
sees as the client.

```
 Environment                Config                      Client address / notes
 -------------------------  --------------------------  ------------------------------------
 Bare metal / VM, Apache    beside metrics.php, or      REMOTE_ADDR is the client. mod_php runs
 (mod_php or PHP-FPM)       /etc/healthcheck/...        as the web user: chmod 640, owner root
                                                        and the web group.
 nginx + PHP-FPM            same; or fastcgi_param      .htaccess is ignored: add the nginx
                                                        deny rule from Security.
 Container / Kubernetes     bind-mount or secret        REMOTE_ADDR can be a gateway, ingress or
                                                        NAT address, not the real client. Use
                                                        TRUSTED_PROXIES (exact IPs) or the
                                                        platform's real-IP setting.
 Shared hosting             beside metrics.php          No /etc access; other accounts may be
                                                        able to read files, so use a MySQL user
                                                        with no privileges beyond connecting.
 IIS (Windows)              beside metrics.php, or      .htaccess is ignored: block requests for
                            HEALTHCHECK_CONFIG          exporter.ini.php* in Request Filtering.
                                                        The file-permission check is skipped.
                                                        Not tested on Windows.
 CDN / load balancer /      -                           Set TRUSTED_PROXIES and PROXY_HEADER.
 any proxy in front
```

- If the web server listens on a Unix socket, or PHP otherwise sees no client address,
  `REMOTE_ADDR` is empty and every request is denied (fail closed). Put a proxy in front and
  use `TRUSTED_PROXIES`, or let the web server's real-IP module set it.
- Prefer a config path outside the webroot when the environment allows one.

## Web server notes

Passing settings through the server instead of the file (optional; the config file is
usually simpler):

```nginx
location = /metrics.php {
    allow 10.0.0.5;
    deny all;
    include snippets/fastcgi-php.conf;
    fastcgi_pass unix:/run/php/php-fpm.sock;
    fastcgi_param CHECK_SMTP 1;
    fastcgi_param SMTP_HOST mail.example.com;
}
```

```apache
<Location "/metrics.php">
    Require ip 10.0.0.5
    SetEnv CHECK_SMTP 1
    SetEnv SMTP_HOST mail.example.com
</Location>
```

Keeping a web-server-level allow rule in addition to `ALLOW_IPS` gives two layers.

## Running from the command line

```bash
CHECK_SMTP=1 SMTP_HOST=mail.example.com php metrics.php

# Or serve it temporarily:
CHECK_SMTP=1 ALLOW_IPS=127.0.0.1 php -S 127.0.0.1:9099 metrics.php
```

## Troubleshooting

```
 Symptom                                  Likely cause
 ---------------------------------------  ----------------------------------------
 403 Forbidden                            Client IP not in ALLOW_IPS, ALLOW_IPS
                                          empty, or config file not found/broken
                                          (check the PHP error log). Behind a proxy,
                                          set TRUSTED_PROXIES (see Security) or the
                                          client is seen as the proxy's address; a
                                          malformed forwarded header is also a 403.
 No healthcheck_* series                  No CHECK_* toggle is enabled.
 healthcheck_cache_available 0            REDIS_HOST is set but Redis can't be used
                                          for the cache (see the PHP error log); checks
                                          run live, nothing is cached.
 A dead service still shows up            You are reading cached results: see
                                          healthcheck_cache_age_seconds; lower CACHE_TTL.
 healthcheck_up 0                         See the PHP error log for the reason. A missing
                                          mysqli extension (MySQL check) or ssl transport
                                          (any *_TLS=1 check) is logged by name, as is a
                                          missing pgsql extension (PostgreSQL check); the
                                          check reports 0 rather than being skipped.
 Settings from env vars ignored under     The web server does not pass the shell
 PHP-FPM/Apache                           environment; use the config file.
```

## Testing

```bash
php tests/run.php                  # everything (about 20 seconds)
php tests/run.php --filter=cache   # only sections whose name contains "cache"
php tests/run.php --list           # list sections
php tests/run.php -v               # also show details for passing checks
```

The suite needs only the `php` CLI (7.4+): no PHPUnit, Composer, Docker, Redis or mail server.
It runs a copy of `metrics.php` under real `php -S` servers and talks to them over HTTP,
against small fake SMTP/POP3/IMAP/Redis backends that it starts itself. It exits non-zero on
any failure, so it works in CI. Everything it writes is under the system temp directory and is
removed afterwards, and it ignores any exporter config on the machine
(`/etc/healthcheck/exporter.ini.php` etc.), so results don't depend on where you run it.

```
 Section             Covers
 ------------------  --------------------------------------------------------------
 static              php -l, example config, .htaccess rules (and that metrics.php is
                     NOT denied), every setting in the code is documented here
 allow list          IPv4/IPv6/CIDR matching, fail-closed defaults
 trusted proxy       header trust, right-to-left walk, spoofing, malformed input
 headers             security headers on 200 and 403, no X-Powered-By
 output              Prometheus text and JSON formats, true/false per service
 mail checks         SMTP/POP3/IMAP up, down, bad banner, log sanitising
 hostile backends    slow-drip, line flood and silent servers are cut off
 config              file lookup, env override, broken/writable/URL configs, blank page
 redis check         password and ACL-user AUTH, SELECT, failure modes
 cache               rate limiting (exact connection counts), TTL, fail-open
 cache untrusted     malformed entries, forgery with/without CACHE_SECRET, replay
 cache access        denied requests never touch Redis; per-endpoint keys
 single flight       simultaneous requests on an empty cache share one run
 http                request shape, status specs, no redirects, body cap, URL validation,
                     hostile servers (endless body/headers, silent, garbage), https + CA
 starttls            STARTTLS/STLS with a throwaway CA (verification, refusal, injection,
                     stalled handshake, no plaintext fallback), cert-expiry metric, cache
                     round trip and CACHE_SECRET coverage of the expiry
 postgres            no-server cases (refused, silent server, missing extension,
                     plaintext warning); OPTIONAL real-server cases if TEST_POSTGRES_HOST,
                     TEST_POSTGRES_USER and TEST_POSTGRES_PASS are set (also TEST_POSTGRES_PORT,
                     _DB, _CA for TLS, _SOCKET_DIR, _QUOTE_USER/_QUOTE_PASS)
 mysql               OPTIONAL: runs only if TEST_MYSQL_HOST, TEST_MYSQL_USER and
                     TEST_MYSQL_PASS are set (optionally TEST_MYSQL_PORT, TEST_MYSQL_DB)
```

Not covered: TLS for MySQL and Redis (MySQL's Ssl_server_not_after parsing was checked by hand
against a real server; mail TLS and STARTTLS use a generated CA; PostgreSQL TLS is covered when
TEST_POSTGRES_CA is set), and a real
Redis, MySQL or mail server (the fakes speak just enough of each protocol). The suite refuses
to run under a web server, so a copy of the repo in a webroot can't be made to execute it.

## License

MIT, see `LICENSE`.
