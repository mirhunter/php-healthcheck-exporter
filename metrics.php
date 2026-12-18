<?php
declare(strict_types=1);

/*
 * Prometheus-style health check exporter.
 *
 * Serve this file via PHP-FPM/Apache/nginx (or `php -S 0.0.0.0:9099 metrics.php`)
 * and point Prometheus at it. Settings come from environment variables and/or a PHP
 * config file that returns an array (/etc/healthcheck/exporter.ini.php, else
 * exporter.ini.php beside this script; override with HEALTHCHECK_CONFIG; see
 * exporter.ini.php.example). Env vars take precedence over the file. Under a web
 * server the file is the practical choice (and keeps MYSQL_PASS out of vhost config).
 * Keys:
 *
 *   ALLOW_IPS         comma/space-separated IPs or CIDRs (v4/v6) allowed to fetch the
 *                     metrics, e.g. "10.0.0.5, 192.168.1.0/24, 2001:db8::/32".
 *                     Matched against REMOTE_ADDR unless the peer is a trusted proxy.
 *                     Web requests with this empty/unset get 403; CLI is exempt.
 *   TRUSTED_PROXIES   IPs/CIDRs of your own reverse proxies/CDN. Only when REMOTE_ADDR is
 *                     one of these is PROXY_HEADER consulted (read right to left, first
 *                     untrusted hop = client). Empty = never trust a header. /0 ignored.
 *   PROXY_HEADER      header holding the client IP (default X-Forwarded-For).
 *
 *   CHECK_MYSQL=1|0   MYSQL_HOST MYSQL_PORT(3306) MYSQL_USER MYSQL_PASS MYSQL_DB
 *                     MYSQL_TLS=1 to require TLS (verified; MYSQL_SSL_CA=ca file,
 *                     MYSQL_SSL_VERIFY=0 to encrypt without verifying; use an IP/hostname,
 *                     not "localhost", which is a unix socket)
 *   CHECK_POSTGRES=1|0  POSTGRES_HOST POSTGRES_PORT(5432) POSTGRES_USER POSTGRES_PASS POSTGRES_DB
 *                     POSTGRES_TLS=1 to require TLS (verify-full; POSTGRES_SSL_CA=ca file,
 *                     POSTGRES_SSL_VERIFY=0 to encrypt without verifying). Needs ext-pgsql.
 *   CHECK_REDIS=1|0   REDIS_HOST REDIS_PORT(6379) REDIS_USER REDIS_PASS REDIS_DB
 *                     REDIS_TLS=1 (verified; REDIS_SSL_CA=ca file)
 *   Result cache: setting REDIS_HOST also caches results in Redis for CACHE_TTL seconds
 *                     (default 15; 0 = off; keep it a bit below your scrape_interval) so
 *                     extra scrapers can't hammer the real services. CACHE_TIMEOUT(1),
 *                     CACHE_SECRET (HMAC-signs entries), REDIS_PREFIX. Fails open.
 *   CHECK_POP3=1|0    POP3_HOST POP3_PORT(110)    POP3_TLS=1 implicit TLS (995) | POP3_STARTTLS=1 (STLS)
 *   CHECK_IMAP=1|0    IMAP_HOST IMAP_PORT(143)    IMAP_TLS=1 implicit TLS (993) | IMAP_STARTTLS=1
 *   CHECK_SMTP=1|0    SMTP_HOST SMTP_PORT(25)     SMTP_TLS=1 implicit TLS (465) | SMTP_STARTTLS=1 (587)
 *                     STARTTLS verifies the certificate, never falls back to plaintext, and is
 *                     mutually exclusive with *_TLS. TLS checks also export the cert expiry.
 *   CHECK_HTTP=1|0    HTTP_URL (http/https only, no credentials, no redirects followed)
 *                     HTTP_METHOD(GET|HEAD) HTTP_EXPECT_STATUS(200-299) HTTP_EXPECT_BODY(text in
 *                     the first 64 KB) HTTP_SSL_CA HTTP_SSL_VERIFY=0 (https only)
 *   SMTP_EHLO         name announced in EHLO (default: this host's name)
 *   CHECK_TIMEOUT=5   per-check timeout in seconds (1-60)
 *
 * Checks are off unless their CHECK_* toggle is truthy.
 */

// Never leak paths or warnings into the response; failures go to the error log.
ini_set('display_errors', '0');

/** Headers for every response: no caching of health data, no sniffing, no PHP banner. */
function harden_headers(): void
{
    header_remove('X-Powered-By');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    header('X-Robots-Tag: noindex, nofollow');
}

/** Make untrusted text (server banners, DB errors) safe for a log line: printable ASCII, capped. */
function log_safe(string $s): string
{
    return substr((string)preg_replace('/[^\x20-\x7E]/', '?', $s), 0, 200);
}

/** Log a configuration warning once per PHP process (long-lived workers don't flood the log). */
function warn_once(string $msg): void
{
    static $seen = [];
    if (!isset($seen[$msg])) {
        $seen[$msg] = true;
        error_log('healthcheck: warning: ' . $msg);
    }
}

/** True for localhost and 127.0.0.0/8 / ::1: traffic that never leaves this machine. */
function is_loopback_host(string $host): bool
{
    $h = strtolower(trim($host, '[]'));
    return $h === 'localhost' || ($h !== '' && (ip_in_cidr($h, '127.0.0.0/8') || ip_in_cidr($h, '::1')));
}

/** Per-check deadline (set by open_socket); bounds servers that drip replies forever. */
function check_deadline(?float $set = null): float
{
    static $d = 0.0;
    if ($set !== null) {
        $d = $set;
    }
    return $d;
}

/**
 * Settings from exporter.ini.php, a PHP file that `return`s an array keyed by the same
 * names as the env vars; loaded once. Being PHP, it renders blank if requested by URL.
 * A broken or non-array config is logged and treated as empty (so ALLOW_IPS is empty
 * and web requests get 403).
 */
function file_config(): array
{
    static $cfg = null;
    if ($cfg === null) {
        $cfg = [];
        $paths = getenv('HEALTHCHECK_CONFIG')
            ? [getenv('HEALTHCHECK_CONFIG')]
            : ['/etc/healthcheck/exporter.ini.php', __DIR__ . '/exporter.ini.php'];
        foreach ($paths as $path) {
            if (!is_file($path)) {
                continue; // also rejects URL wrappers and directories
            }
            if (!is_readable($path)) {
                // Do NOT fall through to a later path: that could be a stale config with a
                // different allow list. Fail closed instead.
                error_log("healthcheck: config $path exists but is not readable by this user");
                break;
            }
            // POSIX only: Windows reports every file as 0666, which would always trip this.
            $perms = DIRECTORY_SEPARATOR === '/' ? @fileperms($path) : false;
            if ($perms !== false && ($perms & 0002)) {
                error_log("healthcheck: refusing world-writable config $path");
                break; // fail closed: empty config => ALLOW_IPS empty => 403
            }
            if ($perms !== false && ($perms & 0020)) {
                warn_once("config $path is group-writable; anyone in that group can run code as this user");
            }
            if ($perms !== false && ($perms & 0004)) {
                warn_once("config $path is world-readable; it holds credentials (chmod 640)");
            }
            try {
                $r = include $path;
            } catch (Throwable $e) {
                error_log("healthcheck: error in $path: " . $e->getMessage());
                break;
            }
            if (is_array($r)) {
                $cfg = $r;
            } else {
                error_log("healthcheck: $path did not return an array");
            }
            break;
        }
    }
    return $cfg;
}

/** Environment variable wins, then the config file, then the default. */
function env_str(string $name, string $default = ''): string
{
    $v = getenv($name);
    if ($v === false || $v === '') {
        $v = file_config()[$name] ?? '';
    }
    return $v === '' ? $default : (string)$v;
}

function env_bool(string $name): bool
{
    return in_array(strtolower(env_str($name)), ['1', 'true', 'yes', 'on'], true);
}

/**
 * Read one full reply (handles SMTP "250-" continuation lines); returns every line.
 * Bounded by a line cap and the per-check deadline so a hostile or broken server that
 * keeps sending lines can't hold the request open.
 */
function read_reply_lines($fp, bool $multiline): array
{
    $lines = [];
    for ($i = 0; $i < 100; $i++) {
        if (microtime(true) > check_deadline()) {
            throw new RuntimeException('check deadline exceeded');
        }
        $line = fgets($fp, 1024);
        if ($line === false) {
            throw new RuntimeException('connection closed or timed out');
        }
        $lines[] = rtrim($line);
        if (!($multiline && isset($line[3]) && $line[3] === '-')) {
            return $lines;
        }
    }
    throw new RuntimeException('reply too long');
}

/** The last line of a reply (the status line). */
function read_reply($fp, bool $multiline): string
{
    $lines = read_reply_lines($fp, $multiline);
    return (string)end($lines);
}

/** IMAP: skip untagged lines until the tagged completion for $tag (bounded). */
function read_imap_tagged($fp, string $tag): string
{
    for ($i = 0; $i < 100; $i++) {
        $line = read_reply($fp, false);
        if (strncmp($line, $tag . ' ', strlen($tag) + 1) === 0) {
            return $line;
        }
    }
    throw new RuntimeException('no tagged IMAP reply');
}

/** Plausible certificate expiry (unix time): after 1970, before 2100. */
function valid_cert_ts($t): bool
{
    return is_int($t) && $t > 0 && $t <= 4102444800;
}

/** notAfter (unix time) of the certificate the peer presented on this TLS stream, or null. */
function peer_cert_not_after($fp): ?int
{
    if (!function_exists('openssl_x509_parse')) {
        return null;
    }
    $cert = stream_context_get_params($fp)['options']['ssl']['peer_certificate'] ?? null;
    $info = $cert ? @openssl_x509_parse($cert) : false;
    $t = is_array($info) ? ($info['validTo_time_t'] ?? null) : null;
    return valid_cert_ts($t) ? $t : null;
}

/**
 * Upgrade a plain connection to TLS after the server agreed to STARTTLS/STLS. The certificate
 * chain and host name are verified (the stream context was set up by open_socket). Refuses if
 * any plaintext is already buffered: a hostile server or on-path attacker can append bytes to
 * its "go ahead" reply so they get read as if they came over the encrypted channel.
 */
function starttls_upgrade($fp): void
{
    if ((stream_get_meta_data($fp)['unread_bytes'] ?? 0) > 0) {
        throw new RuntimeException('unexpected data after the STARTTLS reply (possible injection)');
    }
    if (@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT) !== true) {
        throw new RuntimeException('TLS handshake failed: ' . (error_get_last()['message'] ?? ''));
    }
}

function open_socket(string $host, int $port, bool $tls, int $timeout, array $ssl = [], bool $starttls = false)
{
    check_deadline(microtime(true) + $timeout);
    if (($tls || $starttls) && !in_array('ssl', stream_get_transports(), true)) {
        throw new RuntimeException('TLS requested but this PHP has no ssl stream transport (openssl missing)');
    }
    $opts = [];
    if ($tls || $starttls) {
        // capture_peer_cert lets us report the certificate's expiry.
        $opts['ssl'] = $ssl + ['capture_peer_cert' => true];
        if ($starttls) {
            // Applied later by starttls_upgrade(): verify the chain and the host name.
            $opts['ssl'] += ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $host];
        }
    }
    $fp = @stream_socket_client(
        ($tls ? 'ssl://' : 'tcp://') . "$host:$port",
        $errno,
        $errstr,
        $timeout,
        STREAM_CLIENT_CONNECT,
        stream_context_create($opts)
    );
    if (!$fp) {
        throw new RuntimeException("connect failed: $errstr ($errno)");
    }
    stream_set_timeout($fp, $timeout);
    return $fp;
}

function check_mysql(int $timeout): ?int
{
    if (!extension_loaded('mysqli')) {
        throw new RuntimeException('mysqli extension is not loaded (install php-mysql / php-mysqli)');
    }
    mysqli_report(MYSQLI_REPORT_OFF);
    $db = mysqli_init();
    $db->options(MYSQLI_OPT_CONNECT_TIMEOUT, $timeout);
    // Never let the server ask us to send local files (rogue-server LOAD DATA LOCAL attack);
    // PHP < 8.1 enables this by default.
    $db->options(MYSQLI_OPT_LOCAL_INFILE, 0);

    // MYSQL_TLS=1 requires an encrypted connection and verifies the server certificate
    // (chain + hostname) unless MYSQL_SSL_VERIFY is off. MYSQL_SSL_CA is a CA bundle file;
    // without it the system trust store is used.
    $tls = env_bool('MYSQL_TLS');
    if (!$tls && env_str('MYSQL_PASS') !== '' && !is_loopback_host(env_str('MYSQL_HOST', '127.0.0.1'))) {
        warn_once('MYSQL_PASS is sent without TLS to a non-loopback host (set MYSQL_TLS=1)');
    }
    $flags = 0;
    if ($tls) {
        $ca = env_str('MYSQL_SSL_CA');
        if ($ca !== '' && !is_file($ca)) {
            throw new RuntimeException('MYSQL_SSL_CA is not a readable file');
        }
        $flags = MYSQLI_CLIENT_SSL;
        $verify = !in_array(strtolower(env_str('MYSQL_SSL_VERIFY', '1')), ['0', 'false', 'no', 'off'], true);
        if ($verify) {
            // The connect flag is what enforces verification; mysqli::options() with
            // MYSQLI_OPT_SSL_VERIFY_SERVER_CERT was tested and did NOT (it silently accepted an
            // untrusted self-signed cert), so don't use it.
            if (!defined('MYSQLI_CLIENT_SSL_VERIFY_SERVER_CERT')) {
                throw new RuntimeException('this mysqli build cannot verify the server certificate');
            }
            $flags |= MYSQLI_CLIENT_SSL_VERIFY_SERVER_CERT;
            $db->ssl_set(null, null, $ca !== '' ? $ca : null, null, null);
        } else {
            // Encrypt-only: pass no CA. With a CA configured mysqlnd verifies regardless of flags.
            $db->ssl_set(null, null, null, null, null);
        }
    }

    $ok = @$db->real_connect(
        env_str('MYSQL_HOST', '127.0.0.1'),
        env_str('MYSQL_USER'),
        env_str('MYSQL_PASS'),
        env_str('MYSQL_DB') ?: null,
        (int)env_str('MYSQL_PORT', '3306'),
        null,
        $flags
    );
    if (!$ok) {
        throw new RuntimeException($db->connect_error ?? 'connect failed');
    }
    $notAfter = null;
    if ($tls) {
        // Never accept a silent downgrade (or a unix-socket connection, e.g. host "localhost").
        $r = $db->query("SHOW SESSION STATUS WHERE Variable_name IN ('Ssl_cipher', 'Ssl_server_not_after')");
        $st = [];
        while ($r && ($row = $r->fetch_row())) {
            $st[(string)$row[0]] = (string)$row[1];
        }
        if (($st['Ssl_cipher'] ?? '') === '') {
            throw new RuntimeException('MYSQL_TLS is set but the connection is not encrypted');
        }
        $t = strtotime($st['Ssl_server_not_after'] ?? '');
        $notAfter = $t !== false && valid_cert_ts($t) ? $t : null;
    }
    if (!$db->query('SELECT 1')) {
        throw new RuntimeException('query failed: ' . $db->error);
    }
    $db->close();
    return $notAfter;
}

/** Quote one libpq connection-string value: 'a b' with \ and ' escaped. */
function pg_quote(string $v): string
{
    return "'" . str_replace(['\\', "'"], ['\\\\', "\\'"], $v) . "'";
}

function check_postgres(int $timeout): ?int
{
    if (!function_exists('pg_connect')) {
        throw new RuntimeException('pgsql extension is not loaded (install php-pgsql)');
    }
    $host = env_str('POSTGRES_HOST', '127.0.0.1');
    $tls = env_bool('POSTGRES_TLS');
    if (!$tls && env_str('POSTGRES_PASS') !== '' && !is_loopback_host($host)) {
        warn_once('POSTGRES_PASS is sent without TLS to a non-loopback host (set POSTGRES_TLS=1)');
    }
    $params = [
        'host' => $host,
        'port' => (string)(int)env_str('POSTGRES_PORT', '5432'),
        'user' => env_str('POSTGRES_USER'),
        'password' => env_str('POSTGRES_PASS'),
        // libpq rounds connect_timeout below 2 s up to 2 s.
        'connect_timeout' => (string)max(2, $timeout),
        'application_name' => 'healthcheck',
    ];
    // libpq would default the database to the user name, which usually doesn't exist.
    $params['dbname'] = env_str('POSTGRES_DB', 'postgres');
    if ($tls) {
        $ca = env_str('POSTGRES_SSL_CA');
        if ($ca !== '' && !is_file($ca)) {
            throw new RuntimeException('POSTGRES_SSL_CA is not a readable file');
        }
        $verify = !in_array(strtolower(env_str('POSTGRES_SSL_VERIFY', '1')), ['0', 'false', 'no', 'off'], true);
        if ($verify) {
            // verify-full checks the chain AND the host name. Without a CA file, "system" uses the
            // OS trust store (needs libpq 16+; older libpq fails closed with an error).
            $params['sslmode'] = 'verify-full';
            $params['sslrootcert'] = $ca !== '' ? $ca : 'system';
        } else {
            $params['sslmode'] = 'require'; // encrypt only, no verification
        }
    }
    $cs = [];
    foreach ($params as $k => $v) {
        if ($v !== '') {
            $cs[] = $k . '=' . pg_quote($v);
        }
    }
    $conn = @pg_connect(implode(' ', $cs), PGSQL_CONNECT_FORCE_NEW);
    if (!$conn) {
        // libpq's message (log only, via log_safe) never contains the password.
        $why = error_get_last()['message'] ?? '';
        throw new RuntimeException('connect failed' . ($why !== '' ? ': ' . $why : ''));
    }
    try {
        // Bounded by our own deadline: libpq has no query timeout, so poll the socket.
        check_deadline(microtime(true) + $timeout);
        $sql = $tls ? 'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()' : 'SELECT 1';
        if (!pg_send_query($conn, $sql)) {
            throw new RuntimeException('query send failed');
        }
        $sock = pg_socket($conn);
        while (pg_connection_busy($conn)) {
            $left = check_deadline() - microtime(true);
            if ($left <= 0) {
                pg_cancel_query($conn);
                throw new RuntimeException('check deadline exceeded');
            }
            $r = [$sock];
            $w = $e = null;
            @stream_select($r, $w, $e, 0, (int)min(200000, $left * 1000000));
        }
        $res = pg_get_result($conn);
        if (!$res || pg_result_status($res) !== PGSQL_TUPLES_OK) {
            throw new RuntimeException('query failed: ' . ($res ? pg_result_error($res) : pg_last_error($conn)));
        }
        $val = pg_fetch_result($res, 0, 0);
        if ($tls) {
            // Never accept a silent downgrade (or a unix-socket connection, e.g. host "localhost").
            if ($val !== 't') {
                throw new RuntimeException('POSTGRES_TLS is set but the connection is not encrypted');
            }
        } elseif ($val !== '1') {
            throw new RuntimeException('unexpected query result');
        }
    } finally {
        @pg_close($conn);
    }
    return null; // libpq does not expose the server certificate
}

/** Open a mail connection: plain, implicit TLS (*_TLS) or STARTTLS (*_STARTTLS); never both. */
function open_mail(string $label, string $host, int $port, bool $tls, bool $starttls, int $timeout)
{
    if ($tls && $starttls) {
        throw new RuntimeException("{$label}_TLS (implicit TLS) and {$label}_STARTTLS are mutually exclusive");
    }
    return open_socket($host, $port, $tls, $timeout, [], $starttls);
}

function check_pop3(int $timeout): ?int
{
    $starttls = env_bool('POP3_STARTTLS');
    $fp = open_mail('POP3', env_str('POP3_HOST', '127.0.0.1'), (int)env_str('POP3_PORT', '110'),
        env_bool('POP3_TLS'), $starttls, $timeout);
    $banner = read_reply($fp, false);
    if (strncmp($banner, '+OK', 3) !== 0) {
        throw new RuntimeException("bad banner: $banner");
    }
    if ($starttls) {
        fwrite($fp, "STLS\r\n");
        $r = read_reply($fp, false);
        if (strncmp($r, '+OK', 3) !== 0) {
            throw new RuntimeException("STLS refused: $r"); // never carry on in plaintext
        }
        starttls_upgrade($fp);
        fwrite($fp, "QUIT\r\n");
        $r = read_reply($fp, false); // proves the encrypted channel works
        if (strncmp($r, '+OK', 3) !== 0) {
            throw new RuntimeException("bad reply after TLS: $r");
        }
    } else {
        fwrite($fp, "QUIT\r\n");
    }
    $na = peer_cert_not_after($fp);
    fclose($fp);
    return $na;
}

function check_imap(int $timeout): ?int
{
    $starttls = env_bool('IMAP_STARTTLS');
    $fp = open_mail('IMAP', env_str('IMAP_HOST', '127.0.0.1'), (int)env_str('IMAP_PORT', '143'),
        env_bool('IMAP_TLS'), $starttls, $timeout);
    $banner = read_reply($fp, false);
    if (strncmp($banner, '* OK', 4) !== 0) {
        throw new RuntimeException("bad banner: $banner");
    }
    if ($starttls) {
        fwrite($fp, "a1 STARTTLS\r\n");
        $r = read_imap_tagged($fp, 'a1');
        if (strncmp($r, 'a1 OK', 5) !== 0) {
            throw new RuntimeException("STARTTLS refused: $r"); // never carry on in plaintext
        }
        starttls_upgrade($fp);
        fwrite($fp, "a2 NOOP\r\n");
        $r = read_imap_tagged($fp, 'a2'); // proves the encrypted channel works
        if (strncmp($r, 'a2 OK', 5) !== 0) {
            throw new RuntimeException("bad reply after TLS: $r");
        }
        fwrite($fp, "a3 LOGOUT\r\n");
    } else {
        fwrite($fp, "a1 LOGOUT\r\n");
    }
    $na = peer_cert_not_after($fp);
    fclose($fp);
    return $na;
}

function check_smtp(int $timeout): ?int
{
    $starttls = env_bool('SMTP_STARTTLS');
    $fp = open_mail('SMTP', env_str('SMTP_HOST', '127.0.0.1'), (int)env_str('SMTP_PORT', '25'),
        env_bool('SMTP_TLS'), $starttls, $timeout);
    $banner = read_reply($fp, true);
    if (strncmp($banner, '220', 3) !== 0) {
        throw new RuntimeException("bad banner: $banner");
    }
    // SMTP_EHLO overrides the name we announce (default: this machine's hostname).
    $ehlo = env_str('SMTP_EHLO');
    if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/', $ehlo)) {
        $ehlo = gethostname() ?: 'localhost';
    }
    fwrite($fp, "EHLO $ehlo\r\n");
    $lines = read_reply_lines($fp, true);
    if (strncmp((string)end($lines), '250', 3) !== 0) {
        throw new RuntimeException('bad EHLO reply: ' . end($lines));
    }
    if ($starttls) {
        $offered = false;
        foreach ($lines as $l) {
            if (preg_match('/^250[ -]STARTTLS\s*$/i', $l)) {
                $offered = true;
            }
        }
        if (!$offered) {
            throw new RuntimeException('server does not offer STARTTLS'); // never carry on in plaintext
        }
        fwrite($fp, "STARTTLS\r\n");
        $r = read_reply($fp, false);
        if (strncmp($r, '220', 3) !== 0) {
            throw new RuntimeException("STARTTLS refused: $r");
        }
        starttls_upgrade($fp);
        fwrite($fp, "EHLO $ehlo\r\n"); // RFC 3207: greet again over TLS; proves the channel works
        $r = read_reply($fp, true);
        if (strncmp($r, '250', 3) !== 0) {
            throw new RuntimeException("bad EHLO reply after TLS: $r");
        }
    }
    fwrite($fp, "QUIT\r\n");
    $na = peer_cert_not_after($fp);
    fclose($fp);
    return $na;
}

/* ---- HTTP(S) check: a small HTTP/1.0 client (no curl, no redirects, bounded) ---- */

/**
 * Validate HTTP_URL (config only, never from the request). Only http/https, no credentials,
 * and nothing that could break out of the request line or the Host header. Returns
 * [https(bool), host, port, request-target, Host header value].
 */
function http_parse_url(string $url): array
{
    if ($url === '') {
        throw new RuntimeException('HTTP_URL is not set');
    }
    if (!preg_match('/^[\x21-\x7E]+$/', $url)) {
        throw new RuntimeException('HTTP_URL contains spaces, control or non-ASCII characters');
    }
    $u = parse_url($url);
    if (!is_array($u) || !isset($u['scheme'], $u['host'])) {
        throw new RuntimeException('HTTP_URL is not a valid URL');
    }
    $scheme = strtolower($u['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        throw new RuntimeException('HTTP_URL must start with http:// or https://');
    }
    if (isset($u['user']) || isset($u['pass'])) {
        throw new RuntimeException('HTTP_URL must not contain credentials');
    }
    $host = trim($u['host'], '[]');
    $isV6 = strpos($host, ':') !== false;
    $okName = preg_match('/^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/', $host) === 1;
    if (!$okName && @inet_pton($host) === false) {
        throw new RuntimeException('HTTP_URL has an invalid host');
    }
    if ($isV6 && @inet_pton($host) === false) {
        throw new RuntimeException('HTTP_URL has an invalid IPv6 address');
    }
    $https = $scheme === 'https';
    $port = $u['port'] ?? ($https ? 443 : 80);
    if (!is_int($port) || $port < 1 || $port > 65535) {
        throw new RuntimeException('HTTP_URL has an invalid port');
    }
    $target = (($u['path'] ?? '') !== '' ? $u['path'] : '/') . (isset($u['query']) ? '?' . $u['query'] : '');
    $hostHeader = ($isV6 ? "[$host]" : $host) . ($port === ($https ? 443 : 80) ? '' : ":$port");
    return [$https, $host, $port, $target, $hostHeader];
}

/** Is $code allowed by a spec like "200-299" or "200,204,301-302"? A bad spec is an error. */
function http_status_ok(int $code, string $spec): bool
{
    $ok = false;
    $tokens = preg_split('/[\s,]+/', $spec, -1, PREG_SPLIT_NO_EMPTY);
    if (!$tokens) {
        throw new RuntimeException('HTTP_EXPECT_STATUS is empty');
    }
    foreach ($tokens as $t) {
        if (!preg_match('/^(\d{3})(?:-(\d{3}))?$/', $t, $m)) {
            throw new RuntimeException('HTTP_EXPECT_STATUS is invalid (use e.g. 200-299,301)');
        }
        if ($code >= (int)$m[1] && $code <= (int)($m[2] ?? $m[1])) {
            $ok = true;
        }
    }
    return $ok;
}

function check_http(int $timeout): ?int
{
    [$https, $host, $port, $target, $hostHeader] = http_parse_url(env_str('HTTP_URL'));
    $method = strtoupper(env_str('HTTP_METHOD', 'GET'));
    if ($method !== 'GET' && $method !== 'HEAD') {
        throw new RuntimeException('HTTP_METHOD must be GET or HEAD');
    }
    $spec = env_str('HTTP_EXPECT_STATUS', '200-299');
    http_status_ok(0, $spec); // validate the spec before any connection is made
    $needle = env_str('HTTP_EXPECT_BODY');
    if ($needle !== '' && ($method === 'HEAD' || strlen($needle) > 1024)) {
        throw new RuntimeException('HTTP_EXPECT_BODY needs GET and at most 1024 bytes');
    }
    $ssl = [];
    if ($https) {
        $verify = !in_array(strtolower(env_str('HTTP_SSL_VERIFY', '1')), ['0', 'false', 'no', 'off'], true);
        $ssl = ['verify_peer' => $verify, 'verify_peer_name' => $verify, 'peer_name' => $host, 'SNI_enabled' => true];
        $ca = env_str('HTTP_SSL_CA');
        if ($ca !== '') {
            if (!is_file($ca)) {
                throw new RuntimeException('HTTP_SSL_CA is not a readable file');
            }
            $ssl['cafile'] = $ca;
        }
    }
    $fp = open_socket(strpos($host, ':') !== false ? "[$host]" : $host, $port, $https, $timeout, $ssl);
    fwrite($fp, "$method $target HTTP/1.0\r\nHost: $hostHeader\r\nUser-Agent: healthcheck-exporter\r\n"
        . "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n");
    if (microtime(true) > check_deadline()) {
        throw new RuntimeException('check deadline exceeded');
    }
    $line = fgets($fp, 1024);
    if ($line === false || !preg_match('#^HTTP/1\.[01] (\d{3})(?: |\r?\n?$)#', $line, $m)) {
        throw new RuntimeException('not an HTTP response');
    }
    $code = (int)$m[1];
    if (!http_status_ok($code, $spec)) {
        throw new RuntimeException("unexpected status $code");
    }
    if ($needle !== '') {
        // Headers (bounded), then at most 64 KB of body, all under the same deadline.
        for ($i = 0;; $i++) {
            if ($i >= 100 || microtime(true) > check_deadline()) {
                throw new RuntimeException($i >= 100 ? 'too many response headers' : 'check deadline exceeded');
            }
            $h = fgets($fp, 8192);
            if ($h === false) {
                throw new RuntimeException('connection closed or timed out');
            }
            if (rtrim($h, "\r\n") === '') {
                break;
            }
        }
        $body = '';
        while (strlen($body) < 65536 && !feof($fp)) {
            if (microtime(true) > check_deadline()) {
                throw new RuntimeException('check deadline exceeded');
            }
            $chunk = fread($fp, 8192);
            if ($chunk === false || ($chunk === '' && !feof($fp))) {
                throw new RuntimeException('connection closed or timed out');
            }
            $body .= $chunk;
        }
        if (strpos(substr($body, 0, 65536), $needle) === false) {
            throw new RuntimeException('expected text not found in the first 64 KB');
        }
    }
    $na = $https ? peer_cert_not_after($fp) : null;
    fclose($fp);
    return $na;
}

/* ---- Minimal Redis client (RESP over a socket; no phpredis needed) ---- */

/** Every argument is sent as a length-prefixed bulk string, so values can't inject commands. */
function redis_send($fp, array $args): void
{
    $cmd = '*' . count($args) . "\r\n";
    foreach ($args as $a) {
        $a = (string)$a;
        $cmd .= '$' . strlen($a) . "\r\n" . $a . "\r\n";
    }
    if (@fwrite($fp, $cmd) === false) {
        throw new RuntimeException('redis write failed');
    }
}

/** One reply: simple string, integer or bulk string (arrays are never expected). Bounded. */
function redis_reply($fp)
{
    if (microtime(true) > check_deadline()) {
        throw new RuntimeException('check deadline exceeded');
    }
    $line = fgets($fp, 1024);
    if ($line === false || $line === '') {
        throw new RuntimeException('connection closed or timed out');
    }
    $rest = rtrim(substr($line, 1));
    switch ($line[0]) {
        case '+':
            return $rest;
        case '-':
            throw new RuntimeException('redis error: ' . $rest);
        case ':':
            return (int)$rest;
        case '$':
            $len = (int)$rest;
            if ($len < 0) {
                return null; // nil
            }
            if ($len > 4096) {
                throw new RuntimeException('redis reply too large');
            }
            $need = $len + 2; // payload + CRLF
            $buf = '';
            while (strlen($buf) < $need) {
                if (microtime(true) > check_deadline()) {
                    throw new RuntimeException('check deadline exceeded');
                }
                $chunk = fread($fp, $need - strlen($buf));
                if ($chunk === false || $chunk === '') {
                    throw new RuntimeException('connection closed or timed out');
                }
                $buf .= $chunk;
            }
            return substr($buf, 0, $len);
    }
    throw new RuntimeException('unexpected redis reply');
}

/** Run one command with a fresh time budget (the shared deadline is reset per command). */
function redis_cmd($fp, array $args, int $timeout)
{
    check_deadline(microtime(true) + $timeout);
    redis_send($fp, $args);
    return redis_reply($fp);
}

/** Connect (optionally TLS with peer verification), AUTH and SELECT as configured. */
function redis_connect(int $timeout)
{
    $tls = env_bool('REDIS_TLS');
    if (!$tls && env_str('REDIS_PASS') !== '' && !is_loopback_host(env_str('REDIS_HOST', '127.0.0.1'))) {
        warn_once('REDIS_PASS is sent without TLS to a non-loopback host (set REDIS_TLS=1)');
    }
    $ssl = [];
    if ($tls) {
        $ssl = ['verify_peer' => true, 'verify_peer_name' => true];
        $ca = env_str('REDIS_SSL_CA');
        if ($ca !== '') {
            if (!is_file($ca)) {
                throw new RuntimeException('REDIS_SSL_CA is not a readable file');
            }
            $ssl['cafile'] = $ca;
        }
    }
    $fp = open_socket(
        env_str('REDIS_HOST', '127.0.0.1'),
        (int)env_str('REDIS_PORT', '6379'),
        $tls,
        $timeout,
        $ssl
    );
    try {
        $pass = env_str('REDIS_PASS');
        if ($pass !== '') {
            $user = env_str('REDIS_USER');
            if (redis_cmd($fp, $user !== '' ? ['AUTH', $user, $pass] : ['AUTH', $pass], $timeout) !== 'OK') {
                throw new RuntimeException('redis AUTH failed');
            }
        }
        $db = env_str('REDIS_DB');
        if ($db !== '' && ctype_digit($db) && (int)$db > 0) {
            if (redis_cmd($fp, ['SELECT', $db], $timeout) !== 'OK') {
                throw new RuntimeException('redis SELECT failed');
            }
        }
    } catch (Throwable $e) {
        fclose($fp);
        throw $e;
    }
    return $fp;
}

function check_redis(int $timeout): ?int
{
    $fp = redis_connect($timeout);
    $reply = redis_cmd($fp, ['PING'], $timeout);
    $na = env_bool('REDIS_TLS') ? peer_cert_not_after($fp) : null;
    fclose($fp);
    if ($reply !== 'PONG') {
        throw new RuntimeException('unexpected PING reply');
    }
    return $na;
}

/* ---- Result cache (Redis): rate-limits the real checks to once per CACHE_TTL ---- */

/**
 * Cache TTL in seconds; 0 = caching off. It is on only when REDIS_HOST is explicitly set
 * (so a Redis that merely exists on localhost is never written to unasked) and CACHE_TTL > 0.
 */
function cache_ttl(): int
{
    if (env_str('REDIS_HOST') === '') {
        return 0;
    }
    $t = env_str('CACHE_TTL', '15');
    return ctype_digit($t) ? min((int)$t, 3600) : 15;
}

/** Short, separate timeout for the cache so a black-holed Redis can't stall every scrape. */
function cache_timeout(): int
{
    return max(1, min(5, (int)env_str('CACHE_TIMEOUT', '1')));
}

/** Key = validated prefix + version + hash of the NON-secret endpoint settings (never passwords). */
function cache_key(array $names): string
{
    $prefix = env_str('REDIS_PREFIX', 'healthcheck:');
    if (!preg_match('/^[A-Za-z0-9:_.-]{1,64}$/', $prefix)) {
        $prefix = 'healthcheck:';
    }
    $settings = [
        'mysql' => ['MYSQL_HOST', 'MYSQL_PORT', 'MYSQL_USER', 'MYSQL_DB', 'MYSQL_TLS', 'MYSQL_SSL_CA', 'MYSQL_SSL_VERIFY'],
        'postgres' => ['POSTGRES_HOST', 'POSTGRES_PORT', 'POSTGRES_USER', 'POSTGRES_DB', 'POSTGRES_TLS', 'POSTGRES_SSL_CA', 'POSTGRES_SSL_VERIFY'],
        'http'  => ['HTTP_URL', 'HTTP_METHOD', 'HTTP_EXPECT_STATUS', 'HTTP_EXPECT_BODY', 'HTTP_SSL_CA', 'HTTP_SSL_VERIFY'],
        'redis' => ['REDIS_HOST', 'REDIS_PORT', 'REDIS_USER', 'REDIS_DB', 'REDIS_TLS', 'REDIS_SSL_CA'],
        'pop3'  => ['POP3_HOST', 'POP3_PORT', 'POP3_TLS', 'POP3_STARTTLS'],
        'imap'  => ['IMAP_HOST', 'IMAP_PORT', 'IMAP_TLS', 'IMAP_STARTTLS'],
        'smtp'  => ['SMTP_HOST', 'SMTP_PORT', 'SMTP_TLS', 'SMTP_STARTTLS'],
    ];
    $fingerprint = [];
    foreach ($names as $n) {
        foreach ($settings[$n] as $k) {
            $fingerprint[$n][$k] = env_str($k);
        }
    }
    return $prefix . 'v1:' . substr(hash('sha256', (string)json_encode($fingerprint)), 0, 16);
}

/**
 * Canonical string that the optional HMAC covers. It includes the KEY, so a validly signed
 * entry copied under a different key (another site sharing this Redis and secret) is rejected.
 */
function cache_canonical(string $key, int $ts, array $results, array $certs = []): string
{
    ksort($results);
    $parts = [];
    foreach ($results as $n => [$up, $secs]) {
        $parts[] = $n . ':' . $up . ':' . sprintf('%.6f', $secs);
    }
    $out = 'hc2|' . $key . '|' . $ts . '|' . implode(',', $parts);
    if ($certs) { // certificate expiries are covered by the signature too
        ksort($certs);
        $c = [];
        foreach ($certs as $n => $t) {
            $c[] = $n . '=' . $t;
        }
        $out .= '|certs:' . implode(',', $c);
    }
    return $out;
}

/**
 * Read and strictly validate the cached entry. The contents are untrusted: ANY deviation
 * (bad JSON, wrong check set, out-of-range values, future or expired timestamp, and a bad
 * or missing signature when CACHE_SECRET is set) is a plain cache miss, never an error.
 * Returns ['results' => name => [up, seconds], 'certs' => name => notAfter, 'age' => int] or null.
 */
function cache_get($fp, string $key, int $ttl, array $names, int $cto): ?array
{
    // GETRANGE (not GET): the reply can never exceed redis_reply()'s cap, so an oversized
    // or planted value is just a truncated, invalid entry (a miss that gets overwritten)
    // instead of an error that would leave the connection out of sync.
    $raw = redis_cmd($fp, ['GETRANGE', $key, '0', '4095'], $cto);
    if (!is_string($raw) || $raw === '') {
        return null;
    }
    $d = json_decode($raw, true);
    if (!is_array($d) || ($d['v'] ?? null) !== 1 || !is_int($d['ts'] ?? null)
        || !is_array($d['results'] ?? null) || count($d['results']) !== count($names)) {
        return null;
    }
    $age = time() - $d['ts'];
    if ($age < -5 || $age > $ttl + 2) {
        return null;
    }
    $results = [];
    foreach ($names as $n) {
        $v = $d['results'][$n] ?? null;
        if (!is_array($v) || array_keys($v) !== [0, 1]) {
            return null;
        }
        [$up, $secs] = $v;
        if (($up !== 0 && $up !== 1) || !(is_int($secs) || is_float($secs)) || $secs < 0 || $secs > 3600) {
            return null;
        }
        $results[$n] = [$up, (float)$secs];
    }
    $certs = [];
    if (array_key_exists('certs', $d)) { // optional: certificate expiries (unix time)
        if (!is_array($d['certs'])) {
            return null;
        }
        foreach ($d['certs'] as $n => $t) {
            if (!in_array($n, $names, true) || !valid_cert_ts($t)) {
                return null;
            }
            $certs[$n] = $t;
        }
    }
    $secret = env_str('CACHE_SECRET');
    if ($secret !== '') {
        $sig = $d['sig'] ?? null;
        if (!is_string($sig) || !hash_equals(hash_hmac('sha256', cache_canonical($key, $d['ts'], $results, $certs), $secret), $sig)) {
            return null;
        }
    }
    return ['results' => $results, 'certs' => $certs, 'age' => max(0, $age)];
}

function cache_put($fp, string $key, array $results, array $certs, int $ttl, int $cto): void
{
    $clean = [];
    foreach ($results as $n => [$up, $secs]) {
        $clean[$n] = [$up, (float)sprintf('%.6f', $secs)];
    }
    $ts = time();
    $entry = ['v' => 1, 'ts' => $ts, 'results' => $clean];
    if ($certs) {
        $entry['certs'] = $certs;
    }
    $secret = env_str('CACHE_SECRET');
    if ($secret !== '') {
        $entry['sig'] = hash_hmac('sha256', cache_canonical($key, $ts, $clean, $certs), $secret);
    }
    if (redis_cmd($fp, ['SET', $key, json_encode($entry), 'EX', (string)$ttl], $cto) !== 'OK') {
        throw new RuntimeException('cache write refused');
    }
}

/** Release our lock only if it is still ours. */
function cache_unlock($fp, string $lockKey, string $token, int $cto): void
{
    if (redis_cmd($fp, ['GETRANGE', $lockKey, '0', '63'], $cto) === $token) {
        redis_cmd($fp, ['DEL', $lockKey], $cto);
    }
}

/**
 * Run every enabled check live. Returns [results, certs]: results is name => [up(0|1), seconds],
 * certs is name => notAfter (unix time) for the checks that saw a TLS certificate and passed.
 */
function run_checks(array $checks, array $names, int $timeout): array
{
    $results = [];
    $certs = [];
    foreach ($names as $name) {
        $t = microtime(true);
        try {
            $na = $checks[$name]($timeout);
            $up = 1;
            if (valid_cert_ts($na)) {
                $certs[$name] = $na;
            }
        } catch (Throwable $e) {
            $up = 0;
            error_log("healthcheck $name failed: " . log_safe($e->getMessage()));
        }
        $results[$name] = [$up, microtime(true) - $t];
    }
    return [$results, $certs];
}

/**
 * Results for the enabled checks, served from the Redis cache when it is configured and
 * reachable, otherwise run live. Fails open: any cache problem just means running the checks.
 * Concurrent requests share one run (single-flight lock). Returns [results, cache] where
 * cache is null (caching off) or ['available' => bool, 'hit' => bool, 'age' => int].
 * Returns [results, cache, certs].
 */
function get_results(array $checks, int $timeout): array
{
    $names = [];
    foreach ($checks as $name => $_) {
        if (env_bool('CHECK_' . strtoupper($name))) {
            $names[] = $name;
        }
    }
    $ttl = $names ? cache_ttl() : 0;
    if ($ttl === 0) {
        [$results, $certs] = run_checks($checks, $names, $timeout);
        return [$results, null, $certs];
    }

    $secret = env_str('CACHE_SECRET');
    if ($secret === '') {
        warn_once('result cache is on without CACHE_SECRET: anyone who can write to this Redis can forge "all up" results');
    } elseif (strlen($secret) < 16) {
        warn_once('CACHE_SECRET is shorter than 16 characters; use a long random value');
    }
    $cto = cache_timeout();
    $state = ['available' => false, 'hit' => false, 'age' => 0];
    $fp = null;
    $key = '';
    $token = null;
    try {
        $fp = redis_connect($cto);
        $state['available'] = true;
        $key = cache_key($names);
        $hit = cache_get($fp, $key, $ttl, $names, $cto);
        if ($hit === null) {
            $token = bin2hex(random_bytes(8));
            $lockTtl = (string)min(60, $timeout * 10);
            if (redis_cmd($fp, ['SET', $key . ':lock', $token, 'NX', 'EX', $lockTtl], $cto) === 'OK') {
                $hit = cache_get($fp, $key, $ttl, $names, $cto); // someone may have just finished
                if ($hit !== null) {
                    cache_unlock($fp, $key . ':lock', $token, $cto);
                    $token = null;
                }
            } else {
                $token = null; // another request is running the checks: wait briefly for its result
                $until = microtime(true) + min($timeout * 2, 3);
                while ($hit === null && microtime(true) < $until) {
                    usleep(200000);
                    $hit = cache_get($fp, $key, $ttl, $names, $cto);
                }
            }
        }
        if ($hit !== null) {
            fclose($fp);
            return [$hit['results'], ['available' => true, 'hit' => true, 'age' => $hit['age']], $hit['certs']];
        }
    } catch (Throwable $e) {
        error_log('healthcheck cache unavailable: ' . log_safe($e->getMessage()));
        $state['available'] = false;
        if (is_resource($fp)) {
            fclose($fp);
        }
        $fp = null;
    }

    [$results, $certs] = run_checks($checks, $names, $timeout);

    if ($fp !== null && $state['available']) {
        try {
            cache_put($fp, $key, $results, $certs, $ttl, $cto);
            if ($token !== null) {
                cache_unlock($fp, $key . ':lock', $token, $cto);
            }
        } catch (Throwable $e) {
            error_log('healthcheck cache write failed: ' . log_safe($e->getMessage()));
        }
        if (is_resource($fp)) {
            fclose($fp);
        }
    }
    return [$results, $state, $certs];
}

function label_escape(string $s): string
{
    return str_replace(['\\', '"', "\n"], ['\\\\', '\\"', '\\n'], $s);
}

/** True if $ip is inside $cidr ("1.2.3.4", "10.0.0.0/8", "2001:db8::/32"). */
function ip_in_cidr(string $ip, string $cidr): bool
{
    [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
    $a = @inet_pton($ip);
    $b = @inet_pton($net);
    if ($a === false || $b === false || strlen($a) !== strlen($b)) {
        return false; // invalid, or IPv4 vs IPv6 mismatch
    }
    $max = strlen($a) * 8;
    // The prefix must be plain digits: (int)"abc", (int)"" and (int)"-0" are all 0, which
    // would turn a typo into a /0 that matches every address.
    if ($bits !== null && !preg_match('/^\d{1,3}$/', $bits)) {
        return false;
    }
    $bits = $bits === null ? $max : (int)$bits;
    if ($bits > $max) {
        return false;
    }
    $bytes = intdiv($bits, 8);
    if ($bytes && substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
        return false;
    }
    $rem = $bits % 8;
    if ($rem === 0) {
        return true;
    }
    $mask = (0xFF << (8 - $rem)) & 0xFF;
    return (ord($a[$bytes]) & $mask) === (ord($b[$bytes]) & $mask);
}

/** Treat IPv4-mapped IPv6 (::ffff:1.2.3.4) as plain IPv4. */
function normalize_ip(string $ip): string
{
    if (stripos($ip, '::ffff:') === 0 && strpos($ip, '.') !== false) {
        return substr($ip, 7);
    }
    return $ip;
}

/**
 * Split a comma/space-separated list of IPs/CIDRs. With $dropZero, entries with a /0 prefix
 * are discarded (and logged): as a trusted-proxy entry they would trust every client.
 */
function ip_list(string $raw, bool $dropZero = false): array
{
    $out = [];
    foreach (preg_split('/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY) as $entry) {
        if (strpos($entry, '/') !== false && !preg_match('#/\d{1,3}$#', $entry)) {
            error_log("healthcheck: ignoring malformed entry " . log_safe($entry) . " (prefix must be digits)");
            continue;
        }
        if ($dropZero && preg_match('#/0+$#', $entry)) {
            error_log("healthcheck: ignoring trusted proxy entry $entry (/0 would trust everyone)");
            continue;
        }
        $out[] = $entry;
    }
    return $out;
}

function ip_in_list(string $ip, array $list): bool
{
    foreach ($list as $entry) {
        if (ip_in_cidr($ip, $entry)) {
            return true;
        }
    }
    return false;
}

/**
 * The address the allow list is checked against, or null to deny outright.
 *
 * Default: REMOTE_ADDR, the TCP peer. Only when REMOTE_ADDR is itself in TRUSTED_PROXIES is
 * the forwarded header (PROXY_HEADER, default X-Forwarded-For) consulted, so a client that
 * connects directly can never spoof it. The header is walked right to left, skipping our own
 * trusted proxies; the first untrusted address is the client. Anything a client prepends
 * is to the left of what our proxy appended, so it is never reached. A malformed header
 * from a trusted proxy denies the request (it must not fall back to the proxy's own IP,
 * which may be allow-listed).
 */
function client_ip(): ?string
{
    $remote = normalize_ip($_SERVER['REMOTE_ADDR'] ?? '');
    $trusted = ip_list(env_str('TRUSTED_PROXIES'), true);
    if (!$trusted || !ip_in_list($remote, $trusted)) {
        return $remote;
    }
    $header = env_str('PROXY_HEADER', 'X-Forwarded-For');
    if (!preg_match('/^[A-Za-z0-9-]+$/', $header)) {
        error_log('healthcheck: invalid PROXY_HEADER name');
        return null;
    }
    $value = trim($_SERVER['HTTP_' . strtoupper(str_replace('-', '_', $header))] ?? '');
    if ($value === '') {
        return $remote; // trusted proxy sent no header: the proxy itself is the client
    }
    $hops = preg_split('/\s*,\s*/', $value);
    if (count($hops) > 32) {
        return null;
    }
    foreach (array_reverse($hops) as $hop) {
        $hop = normalize_ip($hop);
        if (@inet_pton($hop) === false) {
            return null; // malformed (includes "ip:port" forms): fail closed
        }
        if (!ip_in_list($hop, $trusted)) {
            return $hop;
        }
    }
    return $remote; // the whole chain was our own proxies
}

/** Web requests only (CLI is exempt). Fails closed: empty ALLOW_IPS denies everyone. */
function client_allowed(): bool
{
    if (PHP_SAPI === 'cli') {
        return true;
    }
    $ip = client_ip();
    return $ip !== null && ip_in_list($ip, ip_list(env_str('ALLOW_IPS')));
}

if (!client_allowed()) {
    http_response_code(403);
    harden_headers();
    header('Content-Type: text/plain; charset=utf-8');
    echo "Forbidden\n";
    exit;
}

$scrapeStart = microtime(true);
// Capped so a typo can't pin a web worker for hours (5 checks run one after another).
$timeout = min(60, max(1, (int)env_str('CHECK_TIMEOUT', '5')));

$checks = [
    'mysql' => 'check_mysql',
    'postgres' => 'check_postgres',
    'pop3'  => 'check_pop3',
    'imap'  => 'check_imap',
    'smtp'  => 'check_smtp',
    'redis' => 'check_redis',
    'http'  => 'check_http',
];

// name => [up(0|1), seconds]; $cache is null when caching is off; $certs is name => notAfter.
[$results, $cache, $certs] = get_results($checks, $timeout);

// ?format=json: same data with literal true/false per service (browsers, scripts).
if (($_GET['format'] ?? '') === 'json') {
    $services = [];
    foreach ($results as $name => [$up, $secs]) {
        $services[$name] = ['healthy' => $up === 1, 'duration_seconds' => round($secs, 6)];
        if (isset($certs[$name])) {
            $services[$name]['tls_cert_expires_in_seconds'] = $certs[$name] - time();
        }
    }
    harden_headers();
    header('Content-Type: application/json');
    $out = [
        'php_version' => PHP_VERSION,
        'healthy'     => !in_array(0, array_column($results, 0), true), // all enabled checks pass
        'services'    => $services,
        'scrape_duration_seconds' => round(microtime(true) - $scrapeStart, 6),
    ];
    if ($cache !== null) {
        $out['cache'] = [
            'available'   => $cache['available'],
            'hit'         => $cache['hit'],
            'age_seconds' => $cache['age'],
        ];
    }
    echo json_encode($out, JSON_PRETTY_PRINT | JSON_FORCE_OBJECT) . "\n";
    exit;
}

harden_headers();
header('Content-Type: text/plain; version=0.0.4; charset=utf-8');

echo "# HELP php_info PHP version of the exporter runtime.\n";
echo "# TYPE php_info gauge\n";
printf("php_info{version=\"%s\"} 1\n", label_escape(PHP_VERSION));

if ($results) {
    echo "# HELP healthcheck_up Whether the check succeeded (1) or failed (0).\n";
    echo "# TYPE healthcheck_up gauge\n";
    foreach ($results as $name => [$up, $secs]) {
        printf("healthcheck_up{check=\"%s\"} %d\n", $name, $up);
    }
    echo "# HELP healthcheck_duration_seconds How long the check took.\n";
    echo "# TYPE healthcheck_duration_seconds gauge\n";
    foreach ($results as $name => [$up, $secs]) {
        printf("healthcheck_duration_seconds{check=\"%s\"} %.6f\n", $name, $secs);
    }
    if ($certs) {
        echo "# HELP healthcheck_tls_cert_expiry_seconds Seconds until the TLS certificate the check saw expires.\n";
        echo "# TYPE healthcheck_tls_cert_expiry_seconds gauge\n";
        foreach ($results as $name => $_) {
            if (isset($certs[$name])) {
                printf("healthcheck_tls_cert_expiry_seconds{check=\"%s\"} %d\n", $name, $certs[$name] - time());
            }
        }
    }
}

if ($cache !== null) {
    echo "# HELP healthcheck_cache_available Whether the Redis result cache was reachable (1) or not (0).\n";
    echo "# TYPE healthcheck_cache_available gauge\n";
    printf("healthcheck_cache_available %d\n", $cache['available'] ? 1 : 0);
    echo "# HELP healthcheck_cache_hit 1 if these results came from the cache, 0 if the checks ran live.\n";
    echo "# TYPE healthcheck_cache_hit gauge\n";
    printf("healthcheck_cache_hit %d\n", $cache['hit'] ? 1 : 0);
    echo "# HELP healthcheck_cache_age_seconds Age of the results in this response (0 when live).\n";
    echo "# TYPE healthcheck_cache_age_seconds gauge\n";
    printf("healthcheck_cache_age_seconds %d\n", $cache['age']);
}

echo "# HELP healthcheck_scrape_duration_seconds Total time to run all enabled checks.\n";
echo "# TYPE healthcheck_scrape_duration_seconds gauge\n";
printf("healthcheck_scrape_duration_seconds %.6f\n", microtime(true) - $scrapeStart);
