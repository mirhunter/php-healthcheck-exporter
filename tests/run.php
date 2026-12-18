<?php
declare(strict_types=1);

/*
 * Test suite for metrics.php. Dependency-free: needs only the `php` CLI.
 *
 *   php tests/run.php                 run everything
 *   php tests/run.php --filter=cache  only sections whose name contains "cache"
 *   php tests/run.php --list          list sections
 *   php tests/run.php -v              show details for passing checks too
 *
 * It starts real `php -S` servers running a COPY of metrics.php and talks to them over HTTP,
 * against small fake SMTP/POP3/IMAP/Redis backends it spawns itself (this same file, in
 * --serve mode). Nothing is installed, nothing outside the system temp dir is written, and
 * the exporter's own config lookup is pointed at a nonexistent file so a config on this
 * machine (e.g. /etc/healthcheck/exporter.ini.php) can't change the results.
 *
 * Optional MySQL tests run only if TEST_MYSQL_HOST/USER/PASS (and optionally _PORT/_DB)
 * are set. TLS (MySQL/Redis/mail) is NOT covered here: it needs real certificates.
 *
 * Exit status: 0 = all passed, 1 = at least one failure.
 */

// This file spawns processes: never let a web request run it (e.g. if the repo is copied whole
// into a webroot).
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

if (isset($argv[1]) && strncmp($argv[1], '--serve=', 8) === 0) {
    serve(substr($argv[1], 8), array_slice($argv, 2));
    exit(0);
}

/* =========================== harness =========================== */

$T = [
    'pass' => 0, 'fail' => 0, 'skip' => 0, 'n' => 0, 'verbose' => false,
    'tmp' => '', 'procs' => [], 'section' => '',
];

function check(string $name, bool $ok, string $detail = ''): void
{
    global $T;
    if ($ok) {
        $T['pass']++;
        echo "  ok    $name" . ($T['verbose'] && $detail !== '' ? "  [$detail]" : '') . "\n";
    } else {
        $T['fail']++;
        echo "  FAIL  $name" . ($detail !== '' ? "  [$detail]" : '') . "\n";
    }
}

function skip(string $name, string $why): void
{
    global $T;
    $T['skip']++;
    echo "  skip  $name  ($why)\n";
}

function cleanup(): void
{
    global $T;
    foreach ($T['procs'] as $p) {
        if (is_resource($p)) {
            @proc_terminate($p);
            @proc_close($p);
        }
    }
    $T['procs'] = [];
    if ($T['tmp'] !== '' && is_dir($T['tmp'])) {
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($T['tmp'], FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $f) {
            $f->isDir() && !$f->isLink() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir($T['tmp']);
    }
}

/** A throwaway CA plus leaf certificates (PEM = cert + key, ready for a fake server). */
function make_pki(string $dir): array
{
    @mkdir($dir, 0700, true);
    $cnf = "$dir/openssl.cnf";
    file_put_contents($cnf, "[req]\ndistinguished_name=dn\n[dn]\n"
        . "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
        . "[v3_srv]\nbasicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n"
        . "[v3_bad]\nbasicConstraints=CA:FALSE\nsubjectAltName=DNS:mail.other.example\n");
    $cfg = ['config' => $cnf, 'private_key_bits' => 2048, 'digest_alg' => 'sha256'];
    $caKey = openssl_pkey_new($cfg);
    $caCert = openssl_csr_sign(openssl_csr_new(['commonName' => 'Test CA'], $caKey, $cfg), null, $caKey, 30, $cfg + ['x509_extensions' => 'v3_ca']);
    openssl_x509_export($caCert, $caPem);
    file_put_contents("$dir/ca.pem", $caPem);
    $out = ['ca' => "$dir/ca.pem"];
    foreach (['ok10' => [10, 'v3_srv'], 'ok400' => [400, 'v3_srv'], 'wrongname' => [10, 'v3_bad']] as $name => [$days, $ext]) {
        $k = openssl_pkey_new($cfg);
        $cert = openssl_csr_sign(openssl_csr_new(['commonName' => 'localhost'], $k, $cfg), $caCert, $caKey, $days, $cfg + ['x509_extensions' => $ext]);
        openssl_x509_export($cert, $cp);
        openssl_pkey_export($k, $kp);
        file_put_contents("$dir/$name.pem", $cp . $kp);
        $out[$name] = "$dir/$name.pem";
    }
    return $out;
}

function is_windows(): bool
{
    return DIRECTORY_SEPARATOR === '\\';
}

function free_port(string $host = '127.0.0.1'): int
{
    $addr = strpos($host, ':') !== false ? "[$host]" : $host; // IPv6 literals need brackets
    $s = @stream_socket_server("tcp://$addr:0", $e, $m);
    if (!$s) {
        throw new RuntimeException("cannot bind a test port on $host");
    }
    $name = (string)stream_socket_get_name($s, false);
    fclose($s);
    return (int)substr((string)strrchr($name, ':'), 1);
}

function wait_port(int $port, string $host = '127.0.0.1', float $timeout = 8.0): bool
{
    $end = microtime(true) + $timeout;
    $addr = strpos($host, ':') !== false ? "[$host]" : $host; // IPv6 literals need brackets
    while (microtime(true) < $end) {
        $s = @stream_socket_client("tcp://$addr:$port", $en, $es, 0.3);
        if ($s) {
            fclose($s);
            return true;
        }
        usleep(50000);
    }
    return false;
}

/** Spawn a child with a minimal, explicit environment; stderr goes to $log. */
function spawn(array $cmd, array $env, string $log)
{
    global $T;
    $null = is_windows() ? 'NUL' : '/dev/null';
    $proc = proc_open($cmd, [0 => ['file', $null, 'r'], 1 => ['file', $null, 'w'], 2 => ['file', $log, 'a']], $pipes, null, $env);
    if (!is_resource($proc)) {
        throw new RuntimeException('cannot start ' . $cmd[0]);
    }
    $T['procs'][] = $proc;
    return $proc;
}

function stop_proc($proc): void
{
    if (is_resource($proc)) {
        @proc_terminate($proc);
        @proc_close($proc);
    }
}

/* ----- web servers running a copy of metrics.php ----- */

function start_web(array $env = [], array $opt = []): array
{
    global $T;
    $id = ++$T['n'];
    $dir = $T['tmp'] . "/web$id";
    mkdir($dir, 0700, true);
    copy(dirname(__DIR__) . '/metrics.php', "$dir/metrics.php");
    foreach ($opt['files'] ?? [] as $name => $content) {
        file_put_contents("$dir/$name", $content);
    }
    $host = $opt['host'] ?? '127.0.0.1';
    $port = free_port(trim($host, '[]'));
    $env += ['HEALTHCHECK_CONFIG' => $T['tmp'] . '/none.ini.php'];
    $base = ['PATH' => (string)getenv('PATH')];
    foreach (['SystemRoot', 'TEMP', 'TMP', 'LD_LIBRARY_PATH'] as $k) {
        if (getenv($k) !== false) {
            $base[$k] = (string)getenv($k);
        }
    }
    if (isset($opt['workers'])) {
        $env['PHP_CLI_SERVER_WORKERS'] = (string)$opt['workers'];
    }
    $env = array_filter($env + $base, function ($v) {
        return $v !== null;
    });
    $log = "$dir/server.log";
    touch($log);
    $cmd = array_merge([PHP_BINARY], $opt['php_args'] ?? [], ['-S', "$host:$port", '-t', $dir]);
    $proc = spawn($cmd, $env, $log);
    if (!wait_port($port, trim($host, '[]'))) {
        throw new RuntimeException("web server did not start on $host:$port");
    }
    return ['port' => $port, 'host' => $host, 'dir' => $dir, 'log' => $log, 'proc' => $proc];
}

function web_log(array $w): string
{
    return (string)@file_get_contents($w['log']);
}

function http(array $w, string $path = '/metrics.php', array $headers = []): array
{
    $ctx = stream_context_create(['http' => [
        'method' => 'GET', 'header' => implode("\r\n", array_merge(['Connection: close'], $headers)),
        'ignore_errors' => true, 'timeout' => 30, 'follow_location' => 0,
    ]]);
    $body = @file_get_contents("http://{$w['host']}:{$w['port']}$path", false, $ctx);
    $code = 0;
    $h = [];
    foreach ($http_response_header ?? [] as $i => $line) {
        if ($i === 0 && preg_match('#^HTTP/\S+ (\d+)#', $line, $m)) {
            $code = (int)$m[1];
            continue;
        }
        $p = strpos($line, ':');
        if ($p !== false) {
            $h[strtolower(substr($line, 0, $p))] = trim(substr($line, $p + 1));
        }
    }
    return ['code' => $code, 'headers' => $h, 'body' => $body === false ? '' : $body];
}

/** Start a server, make one request, stop it. */
function probe(array $env, array $headers = [], string $path = '/metrics.php', array $opt = []): array
{
    $w = start_web($env, $opt);
    $r = http($w, $path, $headers);
    $r['log'] = web_log($w);
    stop_proc($w['proc']);
    return $r;
}

function metric(string $body, string $series): ?float
{
    foreach (explode("\n", $body) as $l) {
        if (strncmp($l, $series . ' ', strlen($series) + 1) === 0) {
            return (float)substr($l, strlen($series) + 1);
        }
    }
    return null;
}

function json_of(array $r): array
{
    $d = json_decode($r['body'], true);
    return is_array($d) ? $d : [];
}

/** N simultaneous requests (HTTP/1.0 over raw sockets) to exercise concurrency. */
function parallel_get(array $w, int $n, string $path): array
{
    $socks = [];
    for ($i = 0; $i < $n; $i++) {
        $s = stream_socket_client("tcp://{$w['host']}:{$w['port']}", $e, $m, 10);
        fwrite($s, "GET $path HTTP/1.0\r\nHost: x\r\n\r\n");
        $socks[] = $s;
    }
    $out = [];
    foreach ($socks as $s) {
        $raw = (string)stream_get_contents($s);
        fclose($s);
        $p = strpos($raw, "\r\n\r\n");
        $out[] = $p === false ? '' : substr($raw, $p + 4);
    }
    return $out;
}

/* ----- fake backends (this file, in --serve mode) ----- */

function start_fake(string $kind, string $mode = 'ok', array $extra = []): array
{
    global $T;
    $id = ++$T['n'];
    $port = free_port();
    $log = $T['tmp'] . "/fake$id.log";
    touch($log);
    $proc = spawn(
        array_merge([PHP_BINARY, __FILE__, "--serve=$kind", (string)$port, $mode, $T['tmp']], $extra),
        ['PATH' => (string)getenv('PATH')],
        $log
    );
    // Readiness is signalled with a file, NOT by connecting: a probe connection would be counted
    // by the fake (these tests assert exact connection counts) and would trip slow/silent modes.
    $ready = $T['tmp'] . "/$kind-$port.ready";
    $end = microtime(true) + 8;
    while (!is_file($ready) && microtime(true) < $end) {
        usleep(20000);
    }
    if (!is_file($ready)) {
        throw new RuntimeException("fake $kind did not start");
    }
    return ['port' => $port, 'proc' => $proc, 'conns' => $T['tmp'] . "/$kind-$port.conns"];
}

function conns(array $fake): int
{
    return is_file($fake['conns']) ? count(file($fake['conns'])) : 0;
}

function serve(string $kind, array $a): void
{
    [$port, $mode, $dir] = $a;
    $extra = array_slice($a, 3);
    if ($mode === 'tls' && $kind !== 'redis') {      // implicit TLS: accept() does the handshake
        $ctx = stream_context_create(['ssl' => ['local_cert' => (string)($extra[0] ?? ''), 'verify_peer' => false]]);
        $srv = @stream_socket_server("tls://127.0.0.1:$port", $e, $m, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
    } else {
        $srv = @stream_socket_server("tcp://127.0.0.1:$port", $e, $m);
    }
    if (!$srv) {
        exit(1);
    }
    $conns = "$dir/$kind-$port.conns";
    $GLOBALS['ehlo_file'] = "$dir/$kind-$port.ehlo";
    touch("$dir/$kind-$port.ready");
    if ($kind === 'redis') {
        serve_redis($srv, $conns, $mode, $extra);
        return;
    }
    $until = time() + 600;
    while (time() < $until) {
        $c = @stream_socket_accept($srv, 1);
        if (!$c) {
            continue;
        }
        file_put_contents($conns, "c\n", FILE_APPEND);
        stream_set_timeout($c, 5);
        if ($kind === 'http') {
            serve_http($c, $mode, $extra, "$dir/$kind-$port.req");
        } else {
            serve_mail($c, $kind, $mode, (string)($extra[0] ?? ''));
        }
        @fclose($c);
    }
}

/** Fake web server. Records each request head to $reqfile; hostile behaviour chosen by $mode. */
function serve_http($c, string $mode, array $extra, string $reqfile): void
{
    $head = '';
    while (strlen($head) < 16384 && strpos($head, "\r\n\r\n") === false) {
        $l = fgets($c, 4096);
        if ($l === false) {
            break;
        }
        $head .= $l;
    }
    file_put_contents($reqfile, $head, FILE_APPEND);
    $hdr = "Content-Type: text/plain\r\nConnection: close\r\n\r\n";
    if ($mode === 'silent') {
        sleep(6);
    } elseif ($mode === 'garbage') {
        fwrite($c, "this is not http\r\n");
    } elseif ($mode === 'status503') {
        fwrite($c, "HTTP/1.1 503 Service Unavailable\r\n{$hdr}down for maintenance");
    } elseif ($mode === 'redirect') {                 // $extra[0] = where it points (must never be fetched)
        fwrite($c, "HTTP/1.1 301 Moved Permanently\r\nLocation: {$extra[0]}\r\n{$hdr}moved");
    } elseif ($mode === 'bigbody') {                  // marker only AFTER the 64 KB cap
        fwrite($c, "HTTP/1.0 200 OK\r\n{$hdr}" . str_repeat('a', 70000) . 'NEEDLE-LATE');
    } elseif ($mode === 'drip') {                     // endless body
        fwrite($c, "HTTP/1.0 200 OK\r\n{$hdr}");
        for ($i = 0; $i < 600; $i++) {
            if (@fwrite($c, 'x') === false) {
                break;
            }
            usleep(100000);
        }
    } elseif ($mode === 'headerflood') {              // endless response headers
        fwrite($c, "HTTP/1.0 200 OK\r\n");
        for ($i = 0; $i < 5000; $i++) {
            if (@fwrite($c, "X-Spam-$i: y\r\n") === false) {
                break;
            }
        }
    } else {                                          // ok / tls
        fwrite($c, "HTTP/1.0 200 OK\r\n{$hdr}all systems NEEDLE-OK go");
    }
}

/** STARTTLS / STLS conversation, with several hostile variants selected by $mode. */
function serve_starttls($c, string $kind, string $mode, string $pem): void
{
    $ready = ['smtp' => "220 Ready to start TLS\r\n", 'pop3' => "+OK Begin TLS\r\n", 'imap' => "a1 OK Begin TLS\r\n"];
    $refuse = ['smtp' => "454 TLS not available\r\n", 'pop3' => "-ERR no TLS\r\n", 'imap' => "a1 NO TLS not available\r\n"];
    if ($kind === 'smtp') {
        fwrite($c, "220 fake ready\r\n");
        fgets($c, 512);                                   // EHLO
        if ($mode === 'starttls-nooffer') {
            fwrite($c, "250 ok\r\n");
            fgets($c, 512);
            return;
        }
        fwrite($c, "250-fake\r\n250-STARTTLS\r\n250 8BITMIME\r\n");
    } else {
        fwrite($c, $kind === 'pop3' ? "+OK ready\r\n" : "* OK ready\r\n");
    }
    fgets($c, 512);                                       // STARTTLS / STLS / a1 STARTTLS
    if ($mode === 'starttls-refuse') {
        fwrite($c, $refuse[$kind]);
        fgets($c, 512);
        return;
    }
    if ($mode === 'starttls-inject') {                    // extra plaintext glued onto the reply
        fwrite($c, $ready[$kind] . ($kind === 'imap' ? "a2 OK injected\r\n" : ($kind === 'smtp' ? "250 injected\r\n" : "+OK injected\r\n")));
        sleep(2);
        return;
    }
    fwrite($c, $ready[$kind]);
    if ($mode === 'starttls-stall') {                     // says "go ahead", never handshakes
        sleep(6);
        return;
    }
    stream_context_set_option($c, 'ssl', 'local_cert', $pem);
    if (@stream_socket_enable_crypto($c, true, STREAM_CRYPTO_METHOD_TLS_SERVER) !== true) {
        return;
    }
    if ($kind === 'smtp') {
        fgets($c, 512);                                   // EHLO again, now encrypted
        fwrite($c, "250 ok\r\n");
    } elseif ($kind === 'pop3') {
        fgets($c, 512);                                   // QUIT
        fwrite($c, "+OK bye\r\n");
        return;
    } else {
        fgets($c, 512);                                   // a2 NOOP
        fwrite($c, "a2 OK done\r\n");
    }
    fgets($c, 512);                                       // QUIT / a3 LOGOUT
}

function serve_mail($c, string $kind, string $mode, string $pem = ''): void
{
    if (strncmp($mode, 'starttls', 8) === 0) {
        serve_starttls($c, $kind, $mode, $pem);
        return;
    }
    if (strncmp($mode, 'slow', 4) === 0) {
        usleep((int)((float)substr($mode, 4) * 1000000));
    }
    if ($mode === 'drip') {            // endless continuation lines, one every 0.1s
        @fwrite($c, "220-hello\r\n");
        for ($i = 0; $i < 600; $i++) {
            if (@fwrite($c, "220-more\r\n") === false) {
                break;
            }
            usleep(100000);
        }
        return;
    }
    if ($mode === 'flood') {           // thousands of continuation lines at once
        for ($i = 0; $i < 5000; $i++) {
            @fwrite($c, "220-spam\r\n");
        }
        return;
    }
    if ($mode === 'evil') {            // control characters / ANSI / CR in a banner
        @fwrite($c, "\x1b[31mEVIL\x07 \rforged: log line\r\n");
        return;
    }
    if ($mode === 'silent') {
        sleep(5);
        return;
    }
    if ($kind === 'smtp') {
        fwrite($c, "220 fake ready\r\n");
        $ehloLine = (string)fgets($c, 512);
        if (isset($GLOBALS['ehlo_file'])) {
            file_put_contents($GLOBALS['ehlo_file'], $ehloLine, FILE_APPEND);
        }
        fwrite($c, "250 ok\r\n");
        fgets($c, 512);
    } elseif ($kind === 'pop3') {
        fwrite($c, "+OK ready\r\n");
        fgets($c, 512);
    } elseif ($kind === 'imap') {
        fwrite($c, "* OK ready\r\n");
        fgets($c, 512);
    }
}

/** Minimal in-memory Redis: AUTH (password / ACL user), SELECT, PING, GET, GETRANGE, SET [EX][NX], DEL. */
function serve_redis($srv, string $conns, string $password, array $extra): void
{
    $users = [];
    foreach ($extra as $u) {
        [$n, $p] = explode(':', $u, 2);
        $users[$n] = $p;
    }
    $store = [];
    $clients = [];
    $until = time() + 600;
    while (time() < $until) {
        $read = [$srv];
        foreach ($clients as $c) {
            $read[] = $c['s'];
        }
        $w = null;
        $e = null;
        if (@stream_select($read, $w, $e, 1) < 1) {
            continue;
        }
        foreach ($read as $s) {
            if ($s === $srv) {
                $n = @stream_socket_accept($srv, 0);
                if ($n) {
                    stream_set_blocking($n, false);
                    file_put_contents($conns, "c\n", FILE_APPEND);
                    $clients[(int)$n] = ['s' => $n, 'buf' => '', 'auth' => $password === ''];
                }
                continue;
            }
            $id = (int)$s;
            $d = fread($s, 65536);
            if ($d === '' || $d === false) {
                if (feof($s)) {
                    fclose($s);
                    unset($clients[$id]);
                }
                continue;
            }
            $clients[$id]['buf'] .= $d;
            while (($cmd = resp_parse($clients[$id]['buf'])) !== null) {
                fwrite($s, redis_exec($cmd, $clients[$id], $store, $password, $users));
            }
        }
    }
}

function resp_parse(string &$buf): ?array
{
    if ($buf === '') {
        return null;
    }
    if ($buf[0] !== '*') {
        $buf = ''; // inline commands are not supported
        return null;
    }
    $p = strpos($buf, "\r\n");
    if ($p === false) {
        return null;
    }
    $n = (int)substr($buf, 1, $p - 1);
    $pos = $p + 2;
    $args = [];
    for ($i = 0; $i < $n; $i++) {
        if (!isset($buf[$pos]) || $buf[$pos] !== '$') {
            return null;
        }
        $q = strpos($buf, "\r\n", $pos);
        if ($q === false) {
            return null;
        }
        $len = (int)substr($buf, $pos + 1, $q - $pos - 1);
        if (strlen($buf) < $q + 2 + $len + 2) {
            return null;
        }
        $args[] = substr($buf, $q + 2, $len);
        $pos = $q + 2 + $len + 2;
    }
    $buf = (string)substr($buf, $pos);
    return $args;
}

function redis_exec(array $a, array &$client, array &$store, string $password, array $users): string
{
    $cmd = strtoupper($a[0] ?? '');
    $bulk = function ($v) {
        return $v === null ? "\$-1\r\n" : '$' . strlen($v) . "\r\n$v\r\n";
    };
    if ($cmd === 'AUTH') {
        if (count($a) === 2) {
            $ok = $password !== '' && hash_equals($password, $a[1]);
        } elseif (count($a) === 3) {
            $ok = ($a[1] === 'default' && $password !== '' && hash_equals($password, $a[2]))
                || (isset($users[$a[1]]) && hash_equals($users[$a[1]], $a[2]));
        } else {
            return "-ERR wrong number of arguments for 'auth' command\r\n";
        }
        if ($ok) {
            $client['auth'] = true;
            return "+OK\r\n";
        }
        return "-WRONGPASS invalid username-password pair or user is disabled.\r\n";
    }
    if (!$client['auth']) {
        return "-NOAUTH Authentication required.\r\n";
    }
    foreach ($store as $k => $v) {
        if ($v['exp'] > 0 && $v['exp'] < microtime(true)) {
            unset($store[$k]);
        }
    }
    switch ($cmd) {
        case 'PING':
            return "+PONG\r\n";
        case 'SELECT':
            return isset($a[1]) && ctype_digit($a[1]) && (int)$a[1] < 16 ? "+OK\r\n" : "-ERR DB index is out of range\r\n";
        case 'GET':
            return $bulk($store[$a[1] ?? '']['v'] ?? null);
        case 'GETRANGE':
            $v = $store[$a[1] ?? '']['v'] ?? '';
            return $bulk(substr($v, (int)($a[2] ?? 0), (int)($a[3] ?? -1) - (int)($a[2] ?? 0) + 1));
        case 'SET':
            $nx = false;
            $ex = 0;
            for ($i = 3; $i < count($a); $i++) {
                if (strtoupper($a[$i]) === 'NX') {
                    $nx = true;
                } elseif (strtoupper($a[$i]) === 'EX') {
                    $ex = (int)($a[++$i] ?? 0);
                }
            }
            if ($nx && isset($store[$a[1]])) {
                return "\$-1\r\n";
            }
            $store[$a[1]] = ['v' => $a[2] ?? '', 'exp' => $ex > 0 ? microtime(true) + $ex : 0];
            return "+OK\r\n";
        case 'DEL':
            $n = 0;
            foreach (array_slice($a, 1) as $k) {
                if (isset($store[$k])) {
                    unset($store[$k]);
                    $n++;
                }
            }
            return ":$n\r\n";
        case '__KEYS': // test-only helper
            return $bulk(implode("\n", array_keys($store)));
    }
    return "-ERR unknown command\r\n";
}

/* ----- tiny Redis client for the tests (plant / inspect cache entries) ----- */

function rc(array $fake, string $password = 'secret')
{
    $fp = stream_socket_client("tcp://127.0.0.1:{$fake['port']}", $e, $m, 5);
    stream_set_timeout($fp, 5);
    rcmd($fp, ['AUTH', $password]);
    return $fp;
}

function rcmd($fp, array $args)
{
    $cmd = '*' . count($args) . "\r\n";
    foreach ($args as $x) {
        $cmd .= '$' . strlen((string)$x) . "\r\n" . $x . "\r\n";
    }
    fwrite($fp, $cmd);
    $line = (string)fgets($fp);
    $rest = rtrim(substr($line, 1));
    switch ($line[0] ?? '') {
        case '+':
        case '-':
            return $rest;
        case ':':
            return (int)$rest;
        case '$':
            $len = (int)$rest;
            if ($len < 0) {
                return null;
            }
            $buf = '';
            while (strlen($buf) < $len + 2) {
                $buf .= (string)fread($fp, $len + 2 - strlen($buf));
            }
            return substr($buf, 0, $len);
    }
    return null;
}

function cache_keys($fp): array
{
    $k = rcmd($fp, ['__KEYS']);
    $keys = $k === null || $k === '' ? [] : explode("\n", (string)$k);
    return array_values(array_filter($keys, function ($x) {
        return substr($x, -5) !== ':lock';
    }));
}

/* =========================== sections =========================== */

function cfg_file(array $c): string
{
    return "<?php\nreturn " . var_export($c, true) . ";\n";
}

function t_static(): void
{
    $root = dirname(__DIR__);
    foreach (['metrics.php', 'exporter.ini.php.example', 'tests/run.php'] as $f) {
        $out = [];
        exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg("$root/$f") . ' 2>&1', $out, $rc);
        check("php -l $f", $rc === 0, implode(' ', $out));
    }
    $ex = @include "$root/exporter.ini.php.example";
    check('example config returns an array', is_array($ex));
    check('example config has only placeholder credentials',
        is_array($ex) && ($ex['MYSQL_PASS'] ?? '') === 'change-me' && strpos((string)file_get_contents("$root/exporter.ini.php.example"), 'BEGIN ') === false);

    // .htaccess must hide config/docs but must NEVER match metrics.php itself.
    $ht = (string)file_get_contents("$root/.htaccess");
    check('.htaccess has a FilesMatch rule', preg_match('/<FilesMatch "([^"]+)">/', $ht, $m) === 1);
    $re = '#' . ($m[1] ?? '^$') . '#';
    foreach (['exporter.ini.php', 'exporter.ini.php.example', 'exporter.ini', 'README.md', 'AGENTS.md', '.gitignore',
        'exporter.ini.php.bak', 'exporter.ini.php.orig', 'exporter.ini.php.save', 'exporter.ini.php~',
        '.exporter.ini.php.swp', 'exporter.ini.bak'] as $n) {
        check(".htaccess denies $n", preg_match($re, $n) === 1);
    }
    check('.htaccess does NOT deny metrics.php', preg_match($re, 'metrics.php') === 0);

    // MySQL must refuse LOAD DATA LOCAL requests from the server (default is ON before PHP 8.1).
    check('check_mysql disables LOCAL INFILE',
        preg_match('/->options\(MYSQLI_OPT_LOCAL_INFILE,\s*0\)/', (string)file_get_contents("$root/metrics.php")) === 1);

    // Docs stay in sync: every setting the code reads is documented in the README.
    $code = (string)file_get_contents("$root/metrics.php");
    $readme = (string)file_get_contents("$root/README.md");
    preg_match_all("/env_(?:str|bool)\\('([A-Z0-9_]+)'/", $code, $mm);
    $missing = [];
    foreach (array_unique($mm[1]) as $key) {
        if (strpos($readme, $key) === false) {
            $missing[] = $key;
        }
    }
    check('every setting read by metrics.php is documented in README.md', !$missing, 'missing: ' . implode(',', $missing));
    foreach (['CHECK_MYSQL', 'CHECK_POP3', 'CHECK_IMAP', 'CHECK_SMTP', 'CHECK_REDIS'] as $key) {
        check("README documents $key", strpos($readme, $key) !== false);
    }
}

function t_allow_list(): void
{
    $A = ['CHECK_TIMEOUT' => '2'];
    $cases = [
        ['empty ALLOW_IPS denies (fail closed)', $A + ['ALLOW_IPS' => ''], 403],
        ['unset ALLOW_IPS denies', $A, 403],
        ['exact IPv4 match allows', $A + ['ALLOW_IPS' => '127.0.0.1'], 200],
        ['IPv4 CIDR match allows', $A + ['ALLOW_IPS' => '127.0.0.0/8'], 200],
        ['non-matching IP denies', $A + ['ALLOW_IPS' => '10.9.9.9'], 403],
        ['list with spaces and commas', $A + ['ALLOW_IPS' => '10.0.0.1, 127.0.0.1 ,192.0.2.0/24'], 200],
        ['non-matching CIDR denies', $A + ['ALLOW_IPS' => '192.0.2.0/24'], 403],
        ['garbage entries never allow', $A + ['ALLOW_IPS' => 'not-an-ip, 999.1.1.1, 1.2.3.4/99'], 403],
        ['non-numeric prefix is not a /0', $A + ['ALLOW_IPS' => '10.0.0.1/abc'], 403],
        ['empty prefix is not a /0', $A + ['ALLOW_IPS' => '10.0.0.1/'], 403],
        ['"-0" prefix is not a /0', $A + ['ALLOW_IPS' => '10.0.0.1/-0'], 403],
        ['hex "0x0" prefix is not a /0', $A + ['ALLOW_IPS' => '10.0.0.1/0x0'], 403],
        ['bad entry does not stop a good one', $A + ['ALLOW_IPS' => '10.0.0.1/abc,127.0.0.1'], 200],
    ];
    foreach ($cases as [$name, $env, $want]) {
        $r = probe($env);
        check($name, $r['code'] === $want, "got {$r['code']}");
    }
    $r = probe($A + ['ALLOW_IPS' => '10.9.9.9']);
    check('denied body is just "Forbidden"', trim($r['body']) === 'Forbidden', $r['body']);

    if (@stream_socket_server('tcp://[::1]:0')) {
        $w = start_web($A + ['ALLOW_IPS' => '::1'], ['host' => '[::1]']);
        check('IPv6 exact match allows', http($w)['code'] === 200);
        stop_proc($w['proc']);
        $w = start_web($A + ['ALLOW_IPS' => '::/0'], ['host' => '[::1]']);
        check('::/0 allows IPv6 (explicit open list is honoured)', http($w)['code'] === 200);
        stop_proc($w['proc']);
        $w = start_web($A + ['ALLOW_IPS' => '2001:db8::/32'], ['host' => '[::1]']);
        check('non-matching IPv6 CIDR denies', http($w)['code'] === 403);
        stop_proc($w['proc']);
    } else {
        skip('IPv6 allow list', 'no IPv6 loopback');
    }
}

function t_trusted_proxy(): void
{
    $C = '203.0.113.7';
    $base = ['CHECK_TIMEOUT' => '2'];
    $cases = [
        ['feature off: forwarded header ignored', $base + ['ALLOW_IPS' => $C], ["X-Forwarded-For: $C"], 403],
        ['trusted proxy: client in allow list', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '127.0.0.1'], ["X-Forwarded-For: $C"], 200],
        ['trusted proxy: client not in allow list', $base + ['ALLOW_IPS' => '198.51.100.1', 'TRUSTED_PROXIES' => '127.0.0.1'], ["X-Forwarded-For: $C"], 403],
        ['SPOOF: client prepends allowed IP, proxy appends real', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '127.0.0.1'], ["X-Forwarded-For: $C, 198.51.100.99"], 403],
        ['extra trusted hop in the chain is skipped', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '127.0.0.1,10.0.0.0/8'], ["X-Forwarded-For: $C, 10.1.1.1"], 200],
        ['peer not a trusted proxy: header ignored', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '10.0.0.0/8'], ["X-Forwarded-For: $C"], 403],
        ['malformed header, proxy itself allow-listed: DENY', $base + ['ALLOW_IPS' => '127.0.0.1', 'TRUSTED_PROXIES' => '127.0.0.1'], ['X-Forwarded-For: garbage'], 403],
        ['ip:port form fails closed', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '127.0.0.1'], ["X-Forwarded-For: $C:4444"], 403],
        ['no header from a trusted proxy: proxy is the client', $base + ['ALLOW_IPS' => '127.0.0.1', 'TRUSTED_PROXIES' => '127.0.0.1'], [], 200],
        ['trusted 0.0.0.0/0 is ignored (would trust everyone)', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '0.0.0.0/0'], ["X-Forwarded-For: $C"], 403],
        ['trusted /abc is ignored (would be a /0)', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '10.0.0.1/abc'], ["X-Forwarded-For: $C"], 403],
        ['trusted /-0 is ignored (would be a /0)', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '10.0.0.1/-0'], ["X-Forwarded-For: $C"], 403],
        ['PROXY_HEADER=CF-Connecting-IP honoured', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '127.0.0.1', 'PROXY_HEADER' => 'CF-Connecting-IP'], ["CF-Connecting-IP: $C"], 200],
        ['...and X-Forwarded-For ignored when another header is set', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '127.0.0.1', 'PROXY_HEADER' => 'CF-Connecting-IP'], ["X-Forwarded-For: $C"], 403],
        ['IPv6 client via header matches an IPv6 CIDR', $base + ['ALLOW_IPS' => '2001:db8::/32', 'TRUSTED_PROXIES' => '127.0.0.1'], ['X-Forwarded-For: 2001:db8::5'], 200],
        ['invalid PROXY_HEADER name denies', $base + ['ALLOW_IPS' => '127.0.0.1', 'TRUSTED_PROXIES' => '127.0.0.1', 'PROXY_HEADER' => 'X_Bad;x'], ["X-Forwarded-For: $C"], 403],
        ['more than 32 hops denies', $base + ['ALLOW_IPS' => $C, 'TRUSTED_PROXIES' => '127.0.0.1'], ['X-Forwarded-For: ' . implode(', ', array_fill(0, 40, $C))], 403],
        ['empty ALLOW_IPS still denies via a trusted proxy', $base + ['ALLOW_IPS' => '', 'TRUSTED_PROXIES' => '127.0.0.1'], ["X-Forwarded-For: $C"], 403],
    ];
    foreach ($cases as [$name, $env, $hdr, $want]) {
        $r = probe($env, $hdr);
        check($name, $r['code'] === $want, "got {$r['code']}");
    }
}

function t_headers(): void
{
    foreach ([['allowed (200)', '127.0.0.1', 200], ['denied (403)', '10.9.9.9', 403]] as [$name, $allow, $code]) {
        $r = probe(['ALLOW_IPS' => $allow]);
        check("$name: status", $r['code'] === $code);
        check("$name: Cache-Control no-store", ($r['headers']['cache-control'] ?? '') === 'no-store');
        check("$name: X-Content-Type-Options nosniff", ($r['headers']['x-content-type-options'] ?? '') === 'nosniff');
        check("$name: X-Robots-Tag noindex", stripos($r['headers']['x-robots-tag'] ?? '', 'noindex') !== false);
        check("$name: no X-Powered-By", !isset($r['headers']['x-powered-by']));
    }
}

function t_output(): void
{
    $smtp = start_fake('smtp');
    $env = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '2', 'CHECK_SMTP' => '1', 'SMTP_HOST' => '127.0.0.1', 'SMTP_PORT' => (string)$smtp['port'],
        'CHECK_POP3' => '1', 'POP3_HOST' => '127.0.0.1', 'POP3_PORT' => (string)free_port()]; // nothing listens on the POP3 port
    $w = start_web($env);
    $t = http($w);
    check('text: Prometheus content type', strpos($t['headers']['content-type'] ?? '', 'text/plain; version=0.0.4') === 0);
    check('text: php_info reports this PHP version', metric($t['body'], 'php_info{version="' . PHP_VERSION . '"}') === 1.0);
    check('text: healthcheck_up smtp = 1', metric($t['body'], 'healthcheck_up{check="smtp"}') === 1.0);
    check('text: healthcheck_up pop3 = 0', metric($t['body'], 'healthcheck_up{check="pop3"}') === 0.0);
    check('text: a duration for each check, >= 0', (metric($t['body'], 'healthcheck_duration_seconds{check="smtp"}') ?? -1) >= 0
        && (metric($t['body'], 'healthcheck_duration_seconds{check="pop3"}') ?? -1) >= 0);
    check('text: scrape duration present', metric($t['body'], 'healthcheck_scrape_duration_seconds') !== null);
    check('text: disabled checks are absent', strpos($t['body'], 'check="mysql"') === false && strpos($t['body'], 'check="imap"') === false);
    check('text: no cache series without Redis configured', strpos($t['body'], 'healthcheck_cache_') === false);

    $j = http($w, '/metrics.php?format=json');
    $d = json_of($j);
    check('json: content type', strpos($j['headers']['content-type'] ?? '', 'application/json') === 0);
    check('json: smtp healthy === true (a real boolean)', ($d['services']['smtp']['healthy'] ?? null) === true);
    check('json: pop3 healthy === false (a real boolean)', ($d['services']['pop3']['healthy'] ?? null) === false);
    check('json: overall healthy false when any check fails', ($d['healthy'] ?? null) === false);
    check('json: php_version and durations', ($d['php_version'] ?? '') === PHP_VERSION && is_numeric($d['services']['smtp']['duration_seconds'] ?? null));
    check('json: no cache block without Redis configured', !isset($d['cache']));
    stop_proc($w['proc']);

    $d = json_of(probe(['ALLOW_IPS' => '127.0.0.1'], [], '/metrics.php?format=json'));
    check('json: no checks enabled => healthy true, empty services', ($d['healthy'] ?? null) === true && ($d['services'] ?? null) === []);
}

function t_mail_checks(): void
{
    foreach (['smtp', 'pop3', 'imap'] as $kind) {
        $K = strtoupper($kind);
        $f = start_fake($kind);
        $base = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '2', "CHECK_$K" => '1', "{$K}_HOST" => '127.0.0.1'];
        $r = probe($base + ["{$K}_PORT" => (string)$f['port']]);
        check("$kind: healthy server is up", metric($r['body'], "healthcheck_up{check=\"$kind\"}") === 1.0);
        $r = probe($base + ["{$K}_PORT" => (string)free_port()]);
        check("$kind: closed port is down", metric($r['body'], "healthcheck_up{check=\"$kind\"}") === 0.0);
        $bad = start_fake($kind, 'evil');
        $r = probe($base + ["{$K}_PORT" => (string)$bad['port']]);
        check("$kind: bad banner is down", metric($r['body'], "healthcheck_up{check=\"$kind\"}") === 0.0);
        check("$kind: banner control characters never reach the log", strpos($r['log'], "\x1b") === false && strpos($r['log'], "\x07") === false
            && strpos($r['log'], "$kind failed: bad banner") !== false, 'log=' . substr(str_replace("\x1b", '<ESC>', $r['log']), 0, 160));
        check("$kind: banner text never reaches the response", strpos($r['body'], 'EVIL') === false && strpos($r['body'], 'forged') === false);
    }
}

function t_hostile_backends(): void
{
    $base = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '2', 'CHECK_SMTP' => '1', 'SMTP_HOST' => '127.0.0.1'];
    $drip = start_fake('smtp', 'drip');
    $t0 = microtime(true);
    $r = probe($base + ['SMTP_PORT' => (string)$drip['port']]);
    $el = microtime(true) - $t0;
    check('slow-drip backend: check is cut off near CHECK_TIMEOUT', $el < 5.0, sprintf('%.1fs', $el));
    check('slow-drip backend: reported down', metric($r['body'], 'healthcheck_up{check="smtp"}') === 0.0);
    check('slow-drip backend: reason is the deadline', strpos($r['log'], 'deadline exceeded') !== false);

    $flood = start_fake('smtp', 'flood');
    $t0 = microtime(true);
    $r = probe($base + ['SMTP_PORT' => (string)$flood['port']]);
    check('line flood: capped quickly', microtime(true) - $t0 < 4.0);
    check('line flood: reported down, reason "reply too long"', metric($r['body'], 'healthcheck_up{check="smtp"}') === 0.0 && strpos($r['log'], 'reply too long') !== false);

    $silent = start_fake('smtp', 'silent');
    $t0 = microtime(true);
    $r = probe($base + ['SMTP_PORT' => (string)$silent['port']]);
    check('silent backend: times out near CHECK_TIMEOUT', microtime(true) - $t0 < 5.0 && metric($r['body'], 'healthcheck_up{check="smtp"}') === 0.0);
}

function t_config(): void
{
    $tmp = $GLOBALS['T']['tmp'];
    $ok = cfg_file(['ALLOW_IPS' => '127.0.0.1', 'CHECK_SMTP' => '1', 'SMTP_HOST' => '127.0.0.1', 'SMTP_PORT' => (string)free_port(), 'CHECK_TIMEOUT' => '2']);

    file_put_contents("$tmp/c-ok.ini.php", $ok);
    $r = probe(['HEALTHCHECK_CONFIG' => "$tmp/c-ok.ini.php"]);
    check('config file via HEALTHCHECK_CONFIG is applied', $r['code'] === 200 && metric($r['body'], 'healthcheck_up{check="smtp"}') !== null);
    $r = probe(['HEALTHCHECK_CONFIG' => "$tmp/c-ok.ini.php", 'CHECK_SMTP' => '0']);
    check('environment variable overrides the config file', $r['code'] === 200 && strpos($r['body'], 'check="smtp"') === false);

    file_put_contents("$tmp/c-syntax.ini.php", "<?php return [ 'x' => ;\n");
    $r = probe(['HEALTHCHECK_CONFIG' => "$tmp/c-syntax.ini.php"]);
    check('config with a syntax error: 403, no crash, no PHP error text', $r['code'] === 403 && trim($r['body']) === 'Forbidden');
    file_put_contents("$tmp/c-notarray.ini.php", "<?php return 'nope';\n");
    $r = probe(['HEALTHCHECK_CONFIG' => "$tmp/c-notarray.ini.php"]);
    check('config that does not return an array: 403 and logged', $r['code'] === 403 && strpos($r['log'], 'did not return an array') !== false);

    if (is_windows()) {
        skip('world-writable config refused', 'POSIX permissions only');
    } else {
        file_put_contents("$tmp/c-ww.ini.php", $ok);
        chmod("$tmp/c-ww.ini.php", 0666);
        $r = probe(['HEALTHCHECK_CONFIG' => "$tmp/c-ww.ini.php"]);
        check('world-writable config is refused (403) and logged', $r['code'] === 403 && strpos($r['log'], 'world-writable') !== false);
        chmod("$tmp/c-ww.ini.php", 0640);
        $r = probe(['HEALTHCHECK_CONFIG' => "$tmp/c-ww.ini.php"]);
        check('same file at mode 640 is accepted', $r['code'] === 200);
    }

    $evil = 'data://text/plain;base64,' . base64_encode("<?php return ['ALLOW_IPS' => '0.0.0.0/0'];");
    $r = probe(['HEALTHCHECK_CONFIG' => $evil]);
    check('URL-wrapper config path is ignored (403)', $r['code'] === 403);

    if (is_file('/etc/healthcheck/exporter.ini.php')) {
        skip('config beside the script', '/etc/healthcheck/exporter.ini.php exists on this machine');
    } else {
        $w = start_web(['HEALTHCHECK_CONFIG' => null], ['files' => ['exporter.ini.php' => $ok]]);
        $r = http($w);
        check('drop-in: exporter.ini.php beside metrics.php is used', $r['code'] === 200);
        $c = http($w, '/exporter.ini.php');
        check('requesting exporter.ini.php by URL renders a blank page', $c['code'] === 200 && $c['body'] === '', 'body=' . substr($c['body'], 0, 40));
        stop_proc($w['proc']);
    }

    file_put_contents("$tmp/c-warn.ini.php", "<?php\necho \$undefined;\nreturn " . var_export(['ALLOW_IPS' => '127.0.0.1'], true) . ";\n");
    $r = probe(['HEALTHCHECK_CONFIG' => "$tmp/c-warn.ini.php"], [], '/metrics.php', ['php_args' => ['-d', 'display_errors=1']]);
    check('PHP warnings never leak into the response (display_errors forced off)',
        $r['code'] === 200 && stripos($r['body'], 'warning') === false && stripos($r['body'], 'undefined') === false);
}

function t_hardening(): void
{
    $tmp = $GLOBALS['T']['tmp'];
    $root = dirname(__DIR__);
    $ok = cfg_file(['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '2']);

    // --- config file permissions (POSIX only) ---
    if (is_windows()) {
        skip('config permission warnings', 'POSIX permissions only');
    } else {
        foreach ([[0644, 'world-readable', true], [0640, 'world-readable', false], [0660, 'group-writable', true], [0640, 'group-writable', false]] as [$mode, $word, $want]) {
            $f = "$tmp/perm-" . decoct($mode) . '-' . $word . '.ini.php';
            file_put_contents($f, $ok);
            chmod($f, $mode);
            $r = probe(['HEALTHCHECK_CONFIG' => $f]);
            check(sprintf('config mode %o: %s warning %s, still served', $mode, $word, $want ? 'logged' : 'absent'),
                $r['code'] === 200 && (strpos($r['log'], $word) !== false) === $want, $r['log']);
        }
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            skip('unreadable config fails closed', 'running as root can read everything');
        } else {
            $f = "$tmp/unreadable.ini.php";
            file_put_contents($f, $ok);
            chmod($f, 0000);
            $r = probe(['HEALTHCHECK_CONFIG' => $f]);
            check('config that exists but is unreadable: 403 and logged (never silently skipped)',
                $r['code'] === 403 && strpos($r['log'], 'not readable') !== false, $r['log']);
            chmod($f, 0600);
        }
    }

    // --- CHECK_TIMEOUT is capped (a full-length test would take a minute, so check the rule) ---
    check('CHECK_TIMEOUT is capped at 60 s',
        preg_match('/min\(60,\s*max\(1,\s*\(int\)env_str\(\'CHECK_TIMEOUT\'/', (string)file_get_contents("$root/metrics.php")) === 1);

    // --- result cache without / with a weak CACHE_SECRET ---
    $smtp = start_fake('smtp');
    $redis = start_fake('redis', 'secret');
    $r = probe(cache_env($smtp, $redis));
    check('cache on without CACHE_SECRET: warning logged', $r['code'] === 200 && strpos($r['log'], 'without CACHE_SECRET') !== false, $r['log']);
    $r = probe(cache_env($smtp, $redis, ['CACHE_SECRET' => 'short']));
    check('short CACHE_SECRET: warning logged', strpos($r['log'], 'shorter than 16') !== false, $r['log']);
    $r = probe(cache_env($smtp, $redis, ['CACHE_SECRET' => str_repeat('k', 32)]));
    check('long CACHE_SECRET: no cache-secret warning', $r['code'] === 200 && strpos($r['log'], 'CACHE_SECRET') === false, $r['log']);

    // --- password sent without TLS to a non-loopback host (192.0.2.1 is reserved, never answers) ---
    $base = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '1', 'CACHE_TTL' => '0'];
    if (extension_loaded('mysqli')) {
        $m = $base + ['CHECK_MYSQL' => '1', 'MYSQL_PASS' => 'x', 'MYSQL_USER' => 'u'];
        $r = probe($m + ['MYSQL_HOST' => '192.0.2.1']);
        check('mysql password without TLS to a remote host: warning logged', strpos($r['log'], 'MYSQL_PASS is sent without TLS') !== false, $r['log']);
        $r = probe($m + ['MYSQL_HOST' => '127.0.0.1', 'MYSQL_PORT' => (string)free_port()]);
        check('mysql password to loopback: no warning', strpos($r['log'], 'without TLS') === false, $r['log']);
        $r = probe($m + ['MYSQL_HOST' => '192.0.2.1', 'MYSQL_TLS' => '1']);
        check('mysql password with MYSQL_TLS=1: no warning', strpos($r['log'], 'without TLS') === false, $r['log']);
        check('the password itself never reaches the log', strpos($r['log'], "'x'") === false);
    } else {
        skip('mysql plaintext-password warning', 'mysqli not loaded');
    }
    $rd = $base + ['CHECK_REDIS' => '1', 'REDIS_PASS' => 'x'];
    $r = probe($rd + ['REDIS_HOST' => '192.0.2.1']);
    check('redis password without TLS to a remote host: warning logged', strpos($r['log'], 'REDIS_PASS is sent without TLS') !== false, $r['log']);
    $r = probe($rd + ['REDIS_HOST' => '127.0.0.1', 'REDIS_PORT' => (string)free_port()]);
    check('redis password to loopback: no warning', strpos($r['log'], 'without TLS') === false, $r['log']);

    // --- SMTP_EHLO ---
    $env = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '2', 'CHECK_SMTP' => '1', 'SMTP_HOST' => '127.0.0.1'];
    foreach ([['mon.example.org', "EHLO mon.example.org\r\n"], ['bad name;x', 'EHLO ' . (gethostname() ?: 'localhost') . "\r\n"]] as [$val, $want]) {
        $f = start_fake('smtp');
        $r = probe($env + ['SMTP_PORT' => (string)$f['port'], 'SMTP_EHLO' => $val]);
        $got = (string)@file_get_contents(dirname($f['conns']) . '/smtp-' . $f['port'] . '.ehlo');
        check("SMTP_EHLO='$val': sent " . trim($want), $got === $want && metric($r['body'], 'healthcheck_up{check="smtp"}') === 1.0, trim($got));
    }
}

function t_postgres(): void
{
    $php = escapeshellarg(PHP_BINARY);
    if (!extension_loaded('pgsql')) {
        skip('Postgres check', 'pgsql not loaded in this PHP');
        return;
    }
    $base = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '2', 'CHECK_POSTGRES' => '1', 'CACHE_TTL' => '0'];
    $up = function (array $r): ?float {
        return metric($r['body'], 'healthcheck_up{check="postgres"}');
    };

    // --- no server needed ---
    $r = probe($base + ['POSTGRES_PORT' => (string)free_port(), 'POSTGRES_PASS' => 'x']);
    check('postgres: nothing listening is down', $up($r) === 0.0 && $r['code'] === 200);
    $silent = start_fake('smtp', 'silent');   // accepts the TCP connection, then says nothing
    $t0 = microtime(true);
    $r = probe($base + ['POSTGRES_PORT' => (string)$silent['port'], 'POSTGRES_PASS' => 'x']);
    check('postgres: a server that never answers times out near CHECK_TIMEOUT',
        $up($r) === 0.0 && microtime(true) - $t0 < 6.0, sprintf('%.1fs', microtime(true) - $t0));
    $r = probe($base + ['POSTGRES_HOST' => '192.0.2.1', 'POSTGRES_PASS' => 'x']);
    check('postgres: password without TLS to a remote host logs a warning', strpos($r['log'], 'POSTGRES_PASS is sent without TLS') !== false);
    $r = probe($base + ['POSTGRES_PORT' => (string)free_port(), 'POSTGRES_PASS' => 'x']);
    check('postgres: no plaintext warning for loopback', strpos($r['log'], 'without TLS') === false);
    $r = probe($base + ['POSTGRES_TLS' => '1', 'POSTGRES_SSL_CA' => '/nonexistent/ca.pem', 'POSTGRES_PASS' => 'x']);
    check('postgres: POSTGRES_TLS with a missing CA file is down with a clear reason',
        $up($r) === 0.0 && strpos($r['log'], 'POSTGRES_SSL_CA') !== false);
    $nox = [];
    exec("$php -n -r 'echo function_exists(\"pg_connect\") ? 1 : 0;' 2>&1", $nox);
    if (($nox[0] ?? '1') === '0') {
        $r = probe($base, [], '/metrics.php', ['php_args' => ['-n']]);
        check('postgres: missing pgsql extension is down with a clear reason, other output intact',
            $up($r) === 0.0 && strpos($r['log'], 'pgsql extension is not loaded') !== false && strpos($r['body'], 'php_info') !== false);
    } else {
        skip('postgres: missing extension', 'pgsql cannot be disabled with -n here');
    }

    // --- real server (optional) ---
    $host = getenv('TEST_POSTGRES_HOST');
    if ($host === false || $host === '' || getenv('TEST_POSTGRES_USER') === false) {
        skip('Postgres server tests', 'set TEST_POSTGRES_HOST, TEST_POSTGRES_USER, TEST_POSTGRES_PASS (and optionally TEST_POSTGRES_PORT, TEST_POSTGRES_DB, TEST_POSTGRES_CA, TEST_POSTGRES_SOCKET_DIR, TEST_POSTGRES_QUOTE_USER/_PASS) to run');
        return;
    }
    $pass = (string)getenv('TEST_POSTGRES_PASS');
    $srv = $base + ['POSTGRES_HOST' => $host, 'POSTGRES_PORT' => (string)(getenv('TEST_POSTGRES_PORT') ?: '5432'),
        'POSTGRES_USER' => (string)getenv('TEST_POSTGRES_USER'), 'POSTGRES_DB' => (string)getenv('TEST_POSTGRES_DB')];
    $r = probe($srv + ['POSTGRES_PASS' => $pass]);
    check('postgres: correct credentials are up', $up($r) === 1.0, substr($r['log'], 0, 200));
    check('postgres: duration series present', metric($r['body'], 'healthcheck_duration_seconds{check="postgres"}') !== null);
    $r = probe($srv + ['POSTGRES_PASS' => 'definitely-wrong-' . bin2hex(random_bytes(4))]);
    check('postgres: wrong password is down', $up($r) === 0.0);
    check('postgres: the password never appears in the response or log', strpos($r['body'] . $r['log'], $pass) === false);
    $r = probe($srv + ['POSTGRES_PASS' => $pass, 'CHECK_SMTP' => '1', 'SMTP_PORT' => (string)free_port()]);
    check('postgres: a failing neighbour check does not affect it', $up($r) === 1.0 && metric($r['body'], 'healthcheck_up{check="smtp"}') === 0.0);
    $qu = getenv('TEST_POSTGRES_QUOTE_USER');
    if ($qu !== false && $qu !== '') {
        $r = probe([ 'POSTGRES_USER' => $qu, 'POSTGRES_PASS' => (string)getenv('TEST_POSTGRES_QUOTE_PASS')] + $srv);
        check('postgres: a password containing quotes, backslashes and spaces works', $up($r) === 1.0, substr($r['log'], 0, 200));
        $r = probe([ 'POSTGRES_USER' => $qu, 'POSTGRES_PASS' => "x' host=evil.example"] + $srv);
        check('postgres: connection-string injection through the password is inert', $up($r) === 0.0 && strpos($r['log'], 'evil.example') === false);
    } else {
        skip('postgres: awkward password characters', 'set TEST_POSTGRES_QUOTE_USER / TEST_POSTGRES_QUOTE_PASS');
    }
    $ca = getenv('TEST_POSTGRES_CA');
    if ($ca !== false && $ca !== '') {
        $tls = $srv + ['POSTGRES_PASS' => $pass, 'POSTGRES_TLS' => '1'];
        $r = probe($tls + ['POSTGRES_SSL_CA' => $ca]);
        check('postgres TLS: verified connection with the right CA is up', $up($r) === 1.0, substr($r['log'], 0, 200));
        $r = probe($tls);
        check('postgres TLS: a certificate the system does not trust is down (verification is on)', $up($r) === 0.0);
        $r = probe($tls + ['POSTGRES_SSL_VERIFY' => '0']);
        check('postgres TLS: POSTGRES_SSL_VERIFY=0 encrypts without verifying', $up($r) === 1.0);
        $sock = getenv('TEST_POSTGRES_SOCKET_DIR');
        if ($sock !== false && is_dir($sock)) {
            $r = probe(['POSTGRES_HOST' => $sock, 'POSTGRES_SSL_VERIFY' => '0'] + $tls);
            check('postgres TLS: a unix-socket (unencrypted) connection is rejected', $up($r) === 0.0 && strpos($r['log'], 'not encrypted') !== false);
        }
    } else {
        skip('postgres TLS', 'set TEST_POSTGRES_CA to the server certificate to run');
    }
}

function t_starttls(): void
{
    if (!extension_loaded('openssl')) {
        skip('STARTTLS and certificate expiry', 'openssl not loaded');
        return;
    }
    $pki = make_pki($GLOBALS['T']['tmp'] . '/pki');
    $trust = ['php_args' => ['-d', 'openssl.cafile=' . $pki['ca']]];   // make the exporter trust the test CA
    $base = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '3', 'CACHE_TTL' => '0'];
    $day = 86400;
    $env = function (string $kind, array $fake, array $extra = []) use ($base): array {
        $K = strtoupper($kind);
        return $extra + $base + ["CHECK_$K" => '1', "{$K}_HOST" => '127.0.0.1', "{$K}_PORT" => (string)$fake['port']];
    };
    $up = function (array $r, string $kind): ?float {
        return metric($r['body'], 'healthcheck_up{check="' . $kind . '"}');
    };
    $exp = function (array $r, string $kind): ?float {
        return metric($r['body'], 'healthcheck_tls_cert_expiry_seconds{check="' . $kind . '"}');
    };

    foreach (['smtp', 'imap', 'pop3'] as $kind) {
        $K = strtoupper($kind);
        $f = start_fake($kind, 'starttls', [$pki['ok10']]);
        $r = probe($env($kind, $f, ["{$K}_STARTTLS" => '1']), [], '/metrics.php', $trust);
        check("$kind STARTTLS: verified upgrade works and the check is up", $up($r, $kind) === 1.0, substr($r['log'], 0, 300));
        $e = $exp($r, $kind);
        check("$kind STARTTLS: certificate expiry reported (~10 days)", $e !== null && $e > 9.9 * $day && $e <= 10 * $day, (string)$e);
        $r = probe($env($kind, $f, ["{$K}_STARTTLS" => '1']));
        check("$kind STARTTLS: a certificate from an untrusted CA is down (verification is on)", $up($r, $kind) === 0.0 && $exp($r, $kind) === null);

        $f = start_fake($kind, 'starttls-refuse', [$pki['ok10']]);
        $r = probe($env($kind, $f, ["{$K}_STARTTLS" => '1']), [], '/metrics.php', $trust);
        check("$kind STARTTLS refused by the server: down, no plaintext fallback", $up($r, $kind) === 0.0 && strpos($r['log'], 'refused') !== false);

        $f = start_fake($kind, 'starttls-inject', [$pki['ok10']]);
        $r = probe($env($kind, $f, ["{$K}_STARTTLS" => '1']), [], '/metrics.php', $trust);
        check("$kind STARTTLS: plaintext injected after the go-ahead is rejected", $up($r, $kind) === 0.0 && strpos($r['log'], 'injection') !== false, substr($r['log'], 0, 300));

        $f = start_fake($kind, 'starttls', [$pki['wrongname']]);
        $r = probe($env($kind, $f, ["{$K}_STARTTLS" => '1']), [], '/metrics.php', $trust);
        check("$kind STARTTLS: a certificate for another host name is down", $up($r, $kind) === 0.0);

        $f = start_fake($kind, 'starttls-stall', [$pki['ok10']]);
        $t0 = microtime(true);
        $r = probe($env($kind, $f, ["{$K}_STARTTLS" => '1']), [], '/metrics.php', $trust);
        check("$kind STARTTLS: a server that never completes the handshake times out",
            $up($r, $kind) === 0.0 && microtime(true) - $t0 < 8.0, sprintf('%.1fs', microtime(true) - $t0));

        $f = start_fake($kind, 'ok');
        $r = probe($env($kind, $f, ["{$K}_STARTTLS" => '1', "{$K}_TLS" => '1']));
        check("$kind: {$K}_TLS and {$K}_STARTTLS together are rejected", $up($r, $kind) === 0.0 && strpos($r['log'], 'mutually exclusive') !== false);
        $r = probe($env($kind, $f));
        check("$kind: no TLS, no expiry series", $up($r, $kind) === 1.0 && strpos($r['body'], 'healthcheck_tls_cert_expiry_seconds') === false);
    }
    $f = start_fake('smtp', 'starttls-nooffer', [$pki['ok10']]);
    $r = probe($env('smtp', $f, ['SMTP_STARTTLS' => '1']), [], '/metrics.php', $trust);
    check('smtp STARTTLS not offered in EHLO: down, no plaintext fallback', $up($r, 'smtp') === 0.0 && strpos($r['log'], 'does not offer STARTTLS') !== false);

    // implicit TLS reports expiry too (a 400 day certificate)
    $f = start_fake('smtp', 'tls', [$pki['ok400']]);
    $w = start_web($env('smtp', $f, ['SMTP_TLS' => '1']), $trust);
    $r = http($w);
    $e = $exp($r, 'smtp');
    check('smtp implicit TLS: up, expiry reported (~400 days)', $up($r, 'smtp') === 1.0 && $e !== null && $e > 399.9 * $day && $e <= 400 * $day, substr(web_log($w), 0, 300));
    $j = json_of(http($w, '/metrics.php?format=json'));
    check('JSON view carries tls_cert_expires_in_seconds for that service',
        isset($j['services']['smtp']['tls_cert_expires_in_seconds']) && $j['services']['smtp']['tls_cert_expires_in_seconds'] > 399 * $day);
    stop_proc($w['proc']);

    // the expiry survives the result cache, and a forged/garbled one is just a miss
    $smtp = start_fake('smtp', 'tls', [$pki['ok400']]);
    $redis = start_fake('redis', 'secret');
    $cenv = cache_env($smtp, $redis, ['SMTP_TLS' => '1']);
    $w = start_web($cenv, $trust);
    $first = http($w);
    $hit = http($w);
    $e1 = $exp($first, 'smtp');
    $e2 = $exp($hit, 'smtp');
    check('cache: first scrape live with expiry; second is a cache hit with the same expiry (to within seconds)',
        metric($hit['body'], 'healthcheck_cache_hit') === 1.0 && $e1 !== null && $e2 !== null && abs($e1 - $e2) < 5.0);
    $rc = rc($redis);
    $key = cache_keys($rc)[0] ?? 'x';
    $entry = json_decode((string)rcmd($rc, ['GETRANGE', $key, '0', '4095']), true);
    check('cache: the entry stores the absolute notAfter time, nothing else about the certificate',
        is_array($entry) && array_keys($entry['certs'] ?? []) === ['smtp'] && is_int($entry['certs']['smtp']));
    $garbled = [
        'certs not an array' => 'x', 'unknown check' => ['mysql' => time() + 100], 'string value' => ['smtp' => 'soon'],
        'negative' => ['smtp' => -5], 'beyond year 2100' => ['smtp' => 9999999999], 'float' => ['smtp' => 1900000000.5],
    ];
    $bad = [];
    foreach ($garbled as $name => $c) {
        $d = $entry;
        $d['certs'] = $c;
        rcmd($rc, ['SET', $key, json_encode($d)]);
        $r = http($w);
        $miss = metric($r['body'], 'healthcheck_cache_hit') === 0.0 && $up($r, 'smtp') === 1.0;
        $fixed = metric(http($w)['body'], 'healthcheck_cache_hit') === 1.0;
        if (!$miss || !$fixed) {
            $bad[] = $name;
        }
    }
    check('cache: ' . count($garbled) . ' malformed certs fields are each a plain miss, then overwritten', !$bad, 'failed: ' . implode(', ', $bad));
    stop_proc($w['proc']);

    // with CACHE_SECRET the signature covers the expiry: changing or removing it is rejected
    $w = start_web(cache_env($smtp, $redis, ['SMTP_TLS' => '1', 'CACHE_SECRET' => 'a-long-enough-secret']), $trust);
    rcmd($rc, ['DEL', $key]);
    http($w);
    $signed = json_decode((string)rcmd($rc, ['GETRANGE', $key, '0', '4095']), true);
    check('signed cache entry includes certs and a signature', isset($signed['sig'], $signed['certs']['smtp']));
    $t = $signed;
    $t['certs']['smtp'] += 86400 * 365;              // pretend the certificate is good for another year
    rcmd($rc, ['SET', $key, json_encode($t)]);
    check('CACHE_SECRET: a tampered expiry is rejected (miss)', metric(http($w)['body'], 'healthcheck_cache_hit') === 0.0);
    rcmd($rc, ['SET', $key, json_encode($signed)]);
    check('...while the untouched signed entry is a hit', metric(http($w)['body'], 'healthcheck_cache_hit') === 1.0);
    $t = $signed;
    unset($t['certs']);
    rcmd($rc, ['SET', $key, json_encode($t)]);
    check('CACHE_SECRET: removing the expiry from a signed entry is rejected (miss)', metric(http($w)['body'], 'healthcheck_cache_hit') === 0.0);
    stop_proc($w['proc']);
    fclose($rc);
}

function t_http(): void
{
    $base = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '2', 'CHECK_HTTP' => '1', 'CACHE_TTL' => '0'];
    $up = function (array $r): ?float {
        return metric($r['body'], 'healthcheck_up{check="http"}');
    };
    $reqs = function (array $f): string {
        return (string)@file_get_contents(dirname($f['conns']) . '/http-' . $f['port'] . '.req');
    };
    $url = function (array $f, string $path = '/health', string $scheme = 'http'): string {
        return "$scheme://127.0.0.1:{$f['port']}$path";
    };

    // --- request shape and basic outcomes ---
    $f = start_fake('http');
    $r = probe($base + ['HTTP_URL' => $url($f, '/health?probe=1&x=%20y')]);
    $req = $reqs($f);
    check('http: a 200 is up, with a duration series', $up($r) === 1.0 && metric($r['body'], 'healthcheck_duration_seconds{check="http"}') !== null, substr($r['log'], 0, 200));
    check('http: sends GET <path?query> HTTP/1.0 and a correct Host header',
        strpos($req, "GET /health?probe=1&x=%20y HTTP/1.0\r\n") === 0 && strpos($req, "Host: 127.0.0.1:{$f['port']}\r\n") !== false, str_replace("\r\n", '|', $req));
    check('http: asks for no compression and closes the connection',
        strpos($req, "Accept-Encoding: identity\r\n") !== false && strpos($req, "Connection: close\r\n") !== false);
    check('http: no cert series for plain http', strpos($r['body'], 'healthcheck_tls_cert_expiry_seconds') === false);
    $r = probe($base + ['HTTP_URL' => $url($f, '/h'), 'HTTP_METHOD' => 'HEAD']);
    check('http: HTTP_METHOD=HEAD is sent', strpos($reqs($f), "HEAD /h HTTP/1.0") !== false && $up($r) === 1.0);

    $f503 = start_fake('http', 'status503');
    $r = probe($base + ['HTTP_URL' => $url($f503, '/secret-path?token=SECRETTOKEN')]);
    check('http: a 503 is down and the reason is logged', $up($r) === 0.0 && strpos($r['log'], 'unexpected status 503') !== false);
    check('http: neither the URL path/token nor the page text reach the response or the log',
        strpos($r['body'] . $r['log'], 'SECRETTOKEN') === false && strpos($r['body'] . $r['log'], 'secret-path') === false && strpos($r['body'] . $r['log'], 'maintenance') === false);
    foreach ([['503', 1.0], ['500-599', 1.0], ['200,204', 0.0], ['200-299,503', 1.0]] as [$spec, $want]) {
        $r = probe($base + ['HTTP_URL' => $url($f503), 'HTTP_EXPECT_STATUS' => $spec]);
        check("http: HTTP_EXPECT_STATUS=$spec against a 503 is " . ($want ? 'up' : 'down'), $up($r) === $want);
    }
    foreach (['abc', '2000', '200-', '200;404'] as $bad) {
        $n = conns($f503);
        $r = probe($base + ['HTTP_URL' => $url($f503), 'HTTP_EXPECT_STATUS' => $bad]);
        check("http: invalid HTTP_EXPECT_STATUS '$bad' is down, logged, and no request is made",
            $up($r) === 0.0 && strpos($r['log'], 'HTTP_EXPECT_STATUS') !== false && conns($f503) === $n);
    }

    // --- redirects are never followed ---
    $evil = start_fake('http');
    $fr = start_fake('http', 'redirect', ["http://127.0.0.1:{$evil['port']}/pwned"]);
    $r = probe($base + ['HTTP_URL' => $url($fr)]);
    check('http: a 301 is down by default and the Location target is never contacted', $up($r) === 0.0 && conns($evil) === 0);
    $r = probe($base + ['HTTP_URL' => $url($fr), 'HTTP_EXPECT_STATUS' => '301']);
    check('http: HTTP_EXPECT_STATUS=301 accepts it, and still never follows it', $up($r) === 1.0 && conns($evil) === 0);

    // --- body check ---
    $r = probe($base + ['HTTP_URL' => $url($f), 'HTTP_EXPECT_BODY' => 'NEEDLE-OK']);
    check('http: HTTP_EXPECT_BODY present in the body is up', $up($r) === 1.0, substr($r['log'], 0, 200));
    $r = probe($base + ['HTTP_URL' => $url($f), 'HTTP_EXPECT_BODY' => 'not-in-the-page']);
    check('http: HTTP_EXPECT_BODY missing is down', $up($r) === 0.0 && strpos($r['log'], 'expected text') !== false);
    $r = probe($base + ['HTTP_URL' => $url($f), 'HTTP_EXPECT_BODY' => 'x', 'HTTP_METHOD' => 'HEAD']);
    check('http: HTTP_EXPECT_BODY with HEAD is a config error (down)', $up($r) === 0.0 && strpos($r['log'], 'HTTP_EXPECT_BODY') !== false);
    $big = start_fake('http', 'bigbody');
    $r = probe($base + ['HTTP_URL' => $url($big), 'HTTP_EXPECT_BODY' => 'NEEDLE-LATE']);
    check('http: only the first 64 KB of the body is searched', $up($r) === 0.0);
    $r = probe($base + ['HTTP_URL' => $url($big)]);
    check('http: without HTTP_EXPECT_BODY the body is not read at all', $up($r) === 1.0);

    // --- hostile / broken servers stay bounded ---
    $drip = start_fake('http', 'drip');
    $t0 = microtime(true);
    $r = probe($base + ['HTTP_URL' => $url($drip), 'HTTP_EXPECT_BODY' => 'never-appears']);
    check('http: an endless body is cut off by CHECK_TIMEOUT', $up($r) === 0.0 && microtime(true) - $t0 < 7.0, sprintf('%.1fs', microtime(true) - $t0));
    $t0 = microtime(true);
    $r = probe($base + ['HTTP_URL' => $url($drip)]);
    check('http: without HTTP_EXPECT_BODY an endless body costs nothing', $up($r) === 1.0 && microtime(true) - $t0 < 3.0);
    $flood = start_fake('http', 'headerflood');
    $t0 = microtime(true);
    $r = probe($base + ['HTTP_URL' => $url($flood), 'HTTP_EXPECT_BODY' => 'x']);
    check('http: an endless header flood is cut off (header cap)', $up($r) === 0.0 && strpos($r['log'], 'too many response headers') !== false && microtime(true) - $t0 < 7.0);
    $silent = start_fake('http', 'silent');
    $t0 = microtime(true);
    $r = probe($base + ['HTTP_URL' => $url($silent)]);
    check('http: a server that never answers times out near CHECK_TIMEOUT', $up($r) === 0.0 && microtime(true) - $t0 < 6.0);
    $garbage = start_fake('http', 'garbage');
    $r = probe($base + ['HTTP_URL' => $url($garbage)]);
    check('http: a non-HTTP reply is down', $up($r) === 0.0 && strpos($r['log'], 'not an HTTP response') !== false);
    $r = probe($base + ['HTTP_URL' => 'http://127.0.0.1:' . free_port() . '/']);
    check('http: nothing listening is down, others unaffected', $up($r) === 0.0 && $r['code'] === 200);

    // --- the URL is validated; nothing invalid ever reaches the network ---
    $n = conns($f);
    $badurls = [
        'unset' => '', 'ftp scheme' => 'ftp://127.0.0.1:' . $f['port'] . '/', 'file scheme' => 'file:///etc/passwd',
        'no scheme' => '127.0.0.1:' . $f['port'] . '/', 'credentials' => 'http://user:pw@127.0.0.1:' . $f['port'] . '/',
        'space in path' => $url($f, '/a b'), 'CRLF in path' => $url($f, "/a\r\nX-Evil: 1"), 'LF in path' => $url($f, "/a\nX-Evil: 1"),
        'non-ASCII' => $url($f, "/caf\xc3\xa9"), 'CRLF in host' => "http://127.0.0.1\r\nX-Evil: 1:{$f['port']}/",
        'bad port' => 'http://127.0.0.1:99999/', 'bad host chars' => "http://ex_ample;.com/",
    ];
    $leaks = [];
    foreach ($badurls as $name => $u) {
        $r = probe($base + ['HTTP_URL' => $u]);
        if ($up($r) !== 0.0) {
            $leaks[] = $name;
        }
    }
    check('http: ' . count($badurls) . ' invalid or dangerous URLs are each down', !$leaks, 'accepted: ' . implode(', ', $leaks));
    check('http: ...and none of them sent a request', conns($f) === $n + 0 && strpos($reqs($f), 'X-Evil') === false);

    // --- https ---
    if (!extension_loaded('openssl')) {
        skip('https checks', 'openssl not loaded');
        return;
    }
    $pki = make_pki($GLOBALS['T']['tmp'] . '/pki-http');
    $trust = ['php_args' => ['-d', 'openssl.cafile=' . $pki['ca']]];
    $day = 86400;
    $ok = start_fake('http', 'tls', [$pki['ok10']]);
    $r = probe($base + ['HTTP_URL' => $url($ok, '/', 'https')], [], '/metrics.php', $trust);
    $e = metric($r['body'], 'healthcheck_tls_cert_expiry_seconds{check="http"}');
    check('https: a certificate from a trusted CA is up, with the expiry reported (~10 days)',
        $up($r) === 1.0 && $e !== null && $e > 9.9 * $day && $e <= 10 * $day, substr($r['log'], 0, 300));
    $r = probe($base + ['HTTP_URL' => $url($ok, '/', 'https')]);
    check('https: an untrusted CA is down (verification is on)', $up($r) === 0.0);
    $r = probe($base + ['HTTP_URL' => $url($ok, '/', 'https'), 'HTTP_SSL_VERIFY' => '0']);
    check('https: HTTP_SSL_VERIFY=0 encrypts without verifying (up)', $up($r) === 1.0);
    $r = probe($base + ['HTTP_URL' => $url($ok, '/', 'https'), 'HTTP_SSL_CA' => $pki['ca']]);
    check('https: HTTP_SSL_CA trusts a private CA', $up($r) === 1.0, substr($r['log'], 0, 300));
    $r = probe($base + ['HTTP_URL' => $url($ok, '/', 'https'), 'HTTP_SSL_CA' => '/nonexistent/ca.pem']);
    check('https: a missing HTTP_SSL_CA file is down with a clear reason', $up($r) === 0.0 && strpos($r['log'], 'HTTP_SSL_CA') !== false);
    $wrong = start_fake('http', 'tls', [$pki['wrongname']]);
    $r = probe($base + ['HTTP_URL' => $url($wrong, '/', 'https'), 'HTTP_SSL_CA' => $pki['ca']]);
    check('https: a certificate for another host name is down', $up($r) === 0.0);
    $r = probe($base + ['HTTP_URL' => $url($f, '/', 'https'), 'HTTP_SSL_CA' => $pki['ca']]);
    check('https: pointing https:// at a plain-http server is down', $up($r) === 0.0);
}

function t_redis_check(): void
{
    $redis = start_fake('redis', 'secret', ['hcuser:aclpass']);
    $base = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '2', 'CHECK_REDIS' => '1', 'REDIS_HOST' => '127.0.0.1',
        'REDIS_PORT' => (string)$redis['port'], 'CACHE_TTL' => '0']; // isolate the check from the cache
    $cases = [
        ['correct password', ['REDIS_PASS' => 'secret'], 1.0],
        ['wrong password', ['REDIS_PASS' => 'nope'], 0.0],
        ['no password (server requires one)', [], 0.0],
        ['ACL user + password (two-argument AUTH)', ['REDIS_USER' => 'hcuser', 'REDIS_PASS' => 'aclpass'], 1.0],
        ['ACL user, wrong password', ['REDIS_USER' => 'hcuser', 'REDIS_PASS' => 'nope'], 0.0],
        ['unknown ACL user', ['REDIS_USER' => 'nobody', 'REDIS_PASS' => 'secret'], 0.0],
        ['user "default" + main password', ['REDIS_USER' => 'default', 'REDIS_PASS' => 'secret'], 1.0],
        ['SELECT a valid db', ['REDIS_PASS' => 'secret', 'REDIS_DB' => '1'], 1.0],
        ['SELECT an out-of-range db', ['REDIS_PASS' => 'secret', 'REDIS_DB' => '99'], 0.0],
        ['nothing listening', ['REDIS_PASS' => 'secret', 'REDIS_PORT' => (string)free_port()], 0.0],
    ];
    foreach ($cases as [$name, $extra, $want]) {
        $r = probe($extra + $base);
        check("redis check: $name", metric($r['body'], 'healthcheck_up{check="redis"}') === $want);
    }
    $r = probe(['REDIS_PASS' => 'nope'] + $base);
    check('redis check: the password never appears in the response or log', strpos($r['body'] . $r['log'], 'nope') === false && strpos($r['body'] . $r['log'], 'secret') === false);
    check('redis check: CACHE_TTL=0 means no cache series', strpos($r['body'], 'healthcheck_cache_') === false);
}

/** Environment for cache tests: one smtp check + the fake redis as the cache. */
function cache_env(array $smtp, array $redis, array $extra = []): array
{
    return $extra + [
        'ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '3', 'CHECK_SMTP' => '1', 'SMTP_HOST' => '127.0.0.1',
        'SMTP_PORT' => (string)$smtp['port'], 'REDIS_HOST' => '127.0.0.1', 'REDIS_PORT' => (string)$redis['port'],
        'REDIS_PASS' => 'secret', 'CACHE_TTL' => '30',
    ];
}

function t_cache(): void
{
    $smtp = start_fake('smtp');
    $redis = start_fake('redis', 'secret');
    $w = start_web(cache_env($smtp, $redis));
    $first = http($w);
    check('cache: first request runs the checks live (hit=0, available=1)',
        metric($first['body'], 'healthcheck_cache_hit') === 0.0 && metric($first['body'], 'healthcheck_cache_available') === 1.0);
    for ($i = 0; $i < 19; $i++) {
        $last = http($w);
    }
    check('cache: later requests are served from the cache (hit=1)', metric($last['body'], 'healthcheck_cache_hit') === 1.0);
    check('cache: RATE LIMIT - 20 requests made exactly 1 backend connection', conns($smtp) === 1, 'connections=' . conns($smtp));
    check('cache: cached response still reports the service up', metric($last['body'], 'healthcheck_up{check="smtp"}') === 1.0);
    $j = json_of(http($w, '/metrics.php?format=json'));
    check('cache: JSON has a cache block', ($j['cache']['available'] ?? null) === true && ($j['cache']['hit'] ?? null) === true && is_int($j['cache']['age_seconds'] ?? null));
    stop_proc($smtp['proc']);
    $masked = http($w);
    check('cache: within the TTL a dead backend is still served from cache (documented tradeoff)',
        metric($masked['body'], 'healthcheck_up{check="smtp"}') === 1.0 && metric($masked['body'], 'healthcheck_cache_hit') === 1.0);
    stop_proc($w['proc']);

    // TTL expiry
    $smtp = start_fake('smtp');
    $w = start_web(cache_env($smtp, $redis, ['CACHE_TTL' => '1', 'SMTP_PORT' => (string)$smtp['port']]));
    http($w);
    sleep(2);
    $r = http($w);
    check('cache: after the TTL the checks run live again', metric($r['body'], 'healthcheck_cache_hit') === 0.0 && conns($smtp) === 2, 'connections=' . conns($smtp));
    stop_proc($w['proc']);

    // CACHE_TTL=0 disables it
    $smtp = start_fake('smtp');
    $w = start_web(cache_env($smtp, $redis, ['CACHE_TTL' => '0']));
    for ($i = 0; $i < 5; $i++) {
        $r = http($w);
    }
    check('cache: CACHE_TTL=0 disables it (5 requests = 5 backend connections, no cache series)', conns($smtp) === 5 && strpos($r['body'], 'healthcheck_cache_') === false);
    stop_proc($w['proc']);

    // fail open
    $smtp = start_fake('smtp');
    $dead = ['port' => free_port()];
    $w = start_web(cache_env($smtp, $dead));
    $r = http($w);
    check('cache: Redis refused - fails open (live result, available=0)',
        metric($r['body'], 'healthcheck_up{check="smtp"}') === 1.0 && metric($r['body'], 'healthcheck_cache_available') === 0.0 && metric($r['body'], 'healthcheck_cache_hit') === 0.0);
    stop_proc($w['proc']);
    $w = start_web(cache_env($smtp, $redis, ['REDIS_PASS' => 'wrong']));
    $r = http($w);
    check('cache: Redis auth failure - fails open', metric($r['body'], 'healthcheck_up{check="smtp"}') === 1.0 && metric($r['body'], 'healthcheck_cache_available') === 0.0);
    stop_proc($w['proc']);

    // a slow check must not starve the cache write (deadline is refreshed per command)
    $slow = start_fake('smtp', 'slow2');
    $w = start_web(cache_env($slow, $redis, ['CHECK_TIMEOUT' => '5']));
    http($w);
    $r = http($w);
    check('cache: a check slower than the cache timeout still gets cached', metric($r['body'], 'healthcheck_cache_hit') === 1.0 && conns($slow) === 1);
    stop_proc($w['proc']);
}

function t_cache_untrusted(): void
{
    $smtp = start_fake('smtp');
    $redis = start_fake('redis', 'secret');
    $w = start_web(cache_env($smtp, $redis));
    http($w);
    $rc = rc($redis);
    $keys = cache_keys($rc);
    check('cache: exactly one entry stored, under the healthcheck: prefix', count($keys) === 1 && strpos($keys[0], 'healthcheck:v1:') === 0, implode(',', $keys));
    $key = $keys[0] ?? 'x';
    $stored = (string)rcmd($rc, ['GETRANGE', $key, '0', '4095']);
    check('cache: stored value holds only status data (no passwords or hosts)',
        strpos($stored, 'secret') === false && strpos($stored, '127.0.0.1') === false && ($d = json_decode($stored, true)) && array_keys($d['results']) === ['smtp']);
    check('cache: no stale lock key left behind', !in_array($key . ':lock', array_filter(explode("\n", (string)rcmd($rc, ['__KEYS']))), true));

    $T = time();
    $e = function (array $over) use ($T): string {
        return json_encode($over + ['v' => 1, 'ts' => $T, 'results' => ['smtp' => [1, 0.01]]], JSON_UNESCAPED_SLASHES);
    };
    $bad = [
        'not JSON' => 'not json', 'empty value' => '', 'wrong version' => $e(['v' => 2]),
        'up=2' => $e(['results' => ['smtp' => [2, 0.01]]]), 'boolean up' => $e(['results' => ['smtp' => [true, 0.01]]]),
        'future timestamp' => $e(['ts' => $T + 1000]), 'expired timestamp' => $e(['ts' => $T - 1000]),
        'extra check name' => $e(['results' => ['smtp' => [1, 0.01], 'mysql' => [1, 0.01]]]),
        'wrong check name' => $e(['results' => ['imap' => [1, 0.01]]]),
        'negative duration' => $e(['results' => ['smtp' => [1, -1]]]), 'absurd duration' => $e(['results' => ['smtp' => [1, 99999]]]),
        'results not an array' => $e(['results' => 'x']), 'oversized (10 KB)' => str_repeat('A', 10000),
    ];
    $bad_ok = [];
    foreach ($bad as $name => $val) {
        rcmd($rc, ['SET', $key, $val]);
        $r = http($w);
        $miss = metric($r['body'], 'healthcheck_cache_hit') === 0.0 && metric($r['body'], 'healthcheck_cache_available') === 1.0 && metric($r['body'], 'healthcheck_up{check="smtp"}') === 1.0;
        $r2 = http($w);
        $fixed = metric($r2['body'], 'healthcheck_cache_hit') === 1.0;   // overwritten by an honest entry
        if (!$miss || !$fixed) {
            $bad_ok[] = $name;
        }
    }
    check('cache: ' . count($bad) . ' malformed/hostile entries are each a plain miss, then overwritten', !$bad_ok, 'failed: ' . implode(', ', $bad_ok));
    stop_proc($w['proc']);

    // forgery, with and without CACHE_SECRET. The backend is DOWN so the truth is smtp=0.
    $deadsmtp = ['port' => free_port()];
    $forged = function (int $ts) {
        return json_encode(['v' => 1, 'ts' => $ts, 'results' => ['smtp' => [1, 0.001]]]);
    };
    $w = start_web(cache_env($deadsmtp, $redis));
    http($w);
    $k2 = cache_keys($rc);
    $key2 = end($k2);
    rcmd($rc, ['SET', $key2, $forged(time())]);
    $r = http($w);
    check('forgery WITHOUT CACHE_SECRET: a well-formed fake "healthy" entry IS accepted (the documented risk)',
        metric($r['body'], 'healthcheck_up{check="smtp"}') === 1.0 && metric($r['body'], 'healthcheck_cache_hit') === 1.0);
    stop_proc($w['proc']);

    $env = cache_env($deadsmtp, $redis, ['CACHE_SECRET' => 'sec1']);
    $w = start_web($env);
    rcmd($rc, ['DEL', $key2]);
    rcmd($rc, ['SET', $key2, $forged(time())]);
    $r = http($w);
    check('forgery WITH CACHE_SECRET: unsigned fake entry rejected, truth reported (down)',
        metric($r['body'], 'healthcheck_up{check="smtp"}') === 0.0 && metric($r['body'], 'healthcheck_cache_hit') === 0.0);
    $r = http($w);
    check('...and the honest signed entry is then served from cache', metric($r['body'], 'healthcheck_up{check="smtp"}') === 0.0 && metric($r['body'], 'healthcheck_cache_hit') === 1.0);
    $honest = (string)rcmd($rc, ['GETRANGE', $key2, '0', '4095']);
    check('signed entry carries an HMAC and not the secret', strpos($honest, '"sig"') !== false && strpos($honest, 'sec1') === false);
    $w2 = start_web(array_merge($env, ['CACHE_SECRET' => 'sec2']));
    $r = http($w2);
    check('a different secret cannot validate the entry (miss)', metric($r['body'], 'healthcheck_cache_hit') === 0.0);
    stop_proc($w2['proc']);
    $d = json_decode((string)rcmd($rc, ['GETRANGE', $key2, '0', '4095']), true);
    $d['results']['smtp'][0] = 1;                       // flip down->up, keep the old signature
    rcmd($rc, ['SET', $key2, json_encode($d)]);
    $r = http($w);
    check('tampered signed entry (status flipped, signature kept) rejected', metric($r['body'], 'healthcheck_up{check="smtp"}') === 0.0 && metric($r['body'], 'healthcheck_cache_hit') === 0.0);
    $d['sig'] = 'deadbeef';
    rcmd($rc, ['SET', $key2, json_encode($d)]);
    $r = http($w);
    check('made-up signature rejected', metric($r['body'], 'healthcheck_up{check="smtp"}') === 0.0 && metric($r['body'], 'healthcheck_cache_hit') === 0.0);
    stop_proc($w['proc']);

    // cross-site replay: same Redis, same secret, same check names, different endpoints
    $upsmtp = start_fake('smtp');
    $wa = start_web(cache_env($upsmtp, $redis, ['CACHE_SECRET' => 'shared']));
    $wb = start_web(cache_env($deadsmtp, $redis, ['CACHE_SECRET' => 'shared']));
    rcmd($rc, ['DEL', $key2]);
    http($wa);
    $before = cache_keys($rc);
    http($wb);
    $after = cache_keys($rc);
    $keyA = null;
    $keyB = null;
    foreach ($after as $k) {
        if (strpos((string)rcmd($rc, ['GETRANGE', $k, '0', '4095']), '"smtp":[1,') !== false) {
            $keyA = $k;
        } else {
            $keyB = $k;
        }
    }
    check('replay setup: two sites, two distinct keys, same check names', $keyA !== null && $keyB !== null && $keyA !== $keyB);
    if ($keyA !== null && $keyB !== null) {
        $entryA = (string)rcmd($rc, ['GETRANGE', $keyA, '0', '4095']);
        rcmd($rc, ['DEL', $keyB]);
        rcmd($rc, ['SET', $keyB, $entryA]);              // copy A's validly signed "healthy" entry under B's key
        $r = http($wb);
        check('REPLAY: site A\'s signed healthy entry planted under site B\'s key is rejected (B reports down)',
            metric($r['body'], 'healthcheck_up{check="smtp"}') === 0.0 && metric($r['body'], 'healthcheck_cache_hit') === 0.0);
        $r = http($wa);
        check('...and site A\'s own entry still verifies under A\'s key', metric($r['body'], 'healthcheck_up{check="smtp"}') === 1.0 && metric($r['body'], 'healthcheck_cache_hit') === 1.0);
    }
    stop_proc($wa['proc']);
    stop_proc($wb['proc']);
    fclose($rc);
}

function t_cache_access(): void
{
    $smtp = start_fake('smtp');
    $redis = start_fake('redis', 'secret');
    $w = start_web(cache_env($smtp, $redis, ['ALLOW_IPS' => '10.9.9.9']));
    for ($i = 0; $i < 4; $i++) {
        $r = http($w);
    }
    check('denied requests (403) make zero connections to Redis and to the backend', $r['code'] === 403 && conns($redis) === 0 && conns($smtp) === 0,
        'redis=' . conns($redis) . ' smtp=' . conns($smtp));
    stop_proc($w['proc']);
    $w = start_web(cache_env($smtp, $redis));
    http($w);
    check('control: an allowed request does reach Redis and the backend', conns($redis) >= 1 && conns($smtp) === 1);
    stop_proc($w['proc']);

    // key isolation: different endpoints must not share a cache entry
    $smtp2 = start_fake('smtp');
    $wa = start_web(cache_env($smtp, $redis));
    $wb = start_web(cache_env($smtp2, $redis));
    http($wa);
    http($wb);
    $rc = rc($redis);
    check('different endpoint settings use different cache keys', count(cache_keys($rc)) === 2);
    fclose($rc);
    stop_proc($wa['proc']);
    stop_proc($wb['proc']);
}

function t_single_flight(): void
{
    if (is_windows() || PHP_VERSION_ID < 70400) {
        skip('single-flight lock', 'needs PHP_CLI_SERVER_WORKERS (PHP 7.4+, not Windows)');
        return;
    }
    $slow = start_fake('smtp', 'slow1');
    $redis = start_fake('redis', 'secret');
    $w = start_web(cache_env($slow, $redis, ['CHECK_TIMEOUT' => '3']), ['workers' => 8]);
    $bodies = parallel_get($w, 8, '/metrics.php');
    $ok = 0;
    foreach ($bodies as $b) {
        if (metric($b, 'healthcheck_up{check="smtp"}') === 1.0) {
            $ok++;
        }
    }
    check('single-flight: 8 simultaneous requests on an empty cache all get a correct answer', $ok === 8, "ok=$ok");
    check('single-flight: ...and made exactly 1 backend connection between them', conns($slow) === 1, 'connections=' . conns($slow));
    stop_proc($w['proc']);
}

function t_mysql(): void
{
    $host = getenv('TEST_MYSQL_HOST');
    if ($host === false || $host === '' || getenv('TEST_MYSQL_USER') === false) {
        skip('MySQL check', 'set TEST_MYSQL_HOST, TEST_MYSQL_USER, TEST_MYSQL_PASS (and optionally TEST_MYSQL_PORT, TEST_MYSQL_DB) to run');
        return;
    }
    if (!extension_loaded('mysqli')) {
        skip('MySQL check', 'mysqli not loaded in this PHP');
        return;
    }
    $base = ['ALLOW_IPS' => '127.0.0.1', 'CHECK_TIMEOUT' => '3', 'CHECK_MYSQL' => '1', 'MYSQL_HOST' => $host,
        'MYSQL_PORT' => (string)(getenv('TEST_MYSQL_PORT') ?: '3306'), 'MYSQL_USER' => (string)getenv('TEST_MYSQL_USER'), 'MYSQL_DB' => (string)getenv('TEST_MYSQL_DB')];
    $r = probe($base + ['MYSQL_PASS' => (string)getenv('TEST_MYSQL_PASS')]);
    check('mysql: correct credentials are up', metric($r['body'], 'healthcheck_up{check="mysql"}') === 1.0, substr($r['log'], 0, 120));
    $r = probe($base + ['MYSQL_PASS' => 'definitely-wrong-' . bin2hex(random_bytes(4))]);
    check('mysql: wrong password is down', metric($r['body'], 'healthcheck_up{check="mysql"}') === 0.0);
    check('mysql: the password never appears in the response or log', strpos($r['body'] . $r['log'], (string)getenv('TEST_MYSQL_PASS')) === false);
    $r = probe(['MYSQL_PORT' => (string)free_port(), 'MYSQL_PASS' => 'x'] + $base);
    check('mysql: nothing listening is down', metric($r['body'], 'healthcheck_up{check="mysql"}') === 0.0);
    $r = probe(['MYSQL_TLS' => '1', 'MYSQL_SSL_CA' => '/nonexistent/ca.pem', 'MYSQL_PASS' => (string)getenv('TEST_MYSQL_PASS')] + $base);
    check('mysql: MYSQL_TLS with a missing CA file is down with a clear reason', metric($r['body'], 'healthcheck_up{check="mysql"}') === 0.0 && strpos($r['log'], 'MYSQL_SSL_CA') !== false);
}

/* =========================== runner =========================== */

$sections = [
    'static' => 't_static', 'allow list' => 't_allow_list', 'trusted proxy' => 't_trusted_proxy',
    'headers' => 't_headers', 'output' => 't_output', 'mail checks' => 't_mail_checks',
    'hostile backends' => 't_hostile_backends', 'config' => 't_config', 'redis check' => 't_redis_check',
    'cache' => 't_cache', 'cache untrusted' => 't_cache_untrusted', 'cache access' => 't_cache_access',
    'single flight' => 't_single_flight', 'mysql' => 't_mysql', 'postgres' => 't_postgres', 'hardening' => 't_hardening', 'starttls' => 't_starttls', 'http' => 't_http',
];

$filter = null;
foreach (array_slice($argv, 1) as $arg) {
    if (strncmp($arg, '--filter=', 9) === 0) {
        $filter = strtolower(substr($arg, 9));
    } elseif ($arg === '-v' || $arg === '--verbose') {
        $T['verbose'] = true;
    } elseif ($arg === '--list') {
        echo implode("\n", array_keys($sections)) . "\n";
        exit(0);
    } else {
        echo "usage: php tests/run.php [--filter=NAME] [--list] [-v]\n";
        exit($arg === '-h' || $arg === '--help' ? 0 : 2);
    }
}

if (version_compare(PHP_VERSION, '7.4.0', '<')) {
    echo "These tests need PHP 7.4+ (proc_open with an argument array).\n";
    exit(2);
}

$T['tmp'] = sys_get_temp_dir() . '/hc-tests-' . bin2hex(random_bytes(4));
mkdir($T['tmp'], 0700, true);
register_shutdown_function('cleanup');
$t0 = microtime(true);
echo 'PHP ' . PHP_VERSION . ", metrics.php under test: " . dirname(__DIR__) . "/metrics.php\n";

foreach ($sections as $name => $fn) {
    if ($filter !== null && strpos($name, $filter) === false) {
        continue;
    }
    echo "\n== $name\n";
    try {
        $fn();
    } catch (Throwable $e) {
        check("section '$name' ran without an error", false, $e->getMessage() . ' @' . basename($e->getFile()) . ':' . $e->getLine());
    }
}

printf("\n%d passed, %d failed, %d skipped in %.1fs\n", $T['pass'], $T['fail'], $T['skip'], microtime(true) - $t0);
exit($T['fail'] > 0 ? 1 : 0);
