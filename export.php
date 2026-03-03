<?php

$config = require __DIR__ . '/config.php';

$clientId     = $config['client_id'];
$clientSecret = $config['client_secret'];
$deviceId     = $config['device_id'];
$baseUrl      = rtrim($config['base_url'], '/');
$dataDir      = __DIR__ . '/data';

if (!is_dir($dataDir)) {
    mkdir($dataDir, 0755, true);
}

// --- Tuya API helpers ---

function tuyaSign(string $method, string $path, string $timestamp, string $clientId, string $secret, string $accessToken = ''): string
{
    $contentHash = hash('sha256', '');
    $stringToSign = strtoupper($method) . "\n" . $contentHash . "\n\n" . urldecode($path);
    $str = $clientId . $accessToken . $timestamp . $stringToSign;
    return strtoupper(hash_hmac('sha256', $str, $secret));
}

function buildSignedPath(string $path, array $params = []): string
{
    if (empty($params)) {
        return $path;
    }
    ksort($params);
    return $path . '?' . http_build_query($params);
}

function tuyaRequest(string $baseUrl, string $signPath, string $clientId, string $secret, string $accessToken = ''): array
{
    $timestamp = (string)(int)(microtime(true) * 1000);
    $sign = tuyaSign('GET', $signPath, $timestamp, $clientId, $secret, $accessToken);

    $headers = [
        'client_id: ' . $clientId,
        'sign: ' . $sign,
        't: ' . $timestamp,
        'sign_method: HMAC-SHA256',
    ];
    if ($accessToken !== '') {
        $headers[] = 'access_token: ' . $accessToken;
    }

    $ch = curl_init($baseUrl . $signPath);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER     => $headers,
        CURLOPT_TIMEOUT        => 30,
    ]);
    $body = curl_exec($ch);
    $err  = curl_error($ch);
    unset($ch);

    if ($body === false) {
        fprintf(STDERR, "cURL error: %s\n", $err);
        exit(1);
    }

    $data = json_decode($body, true);
    if ($data === null) {
        fprintf(STDERR, "Invalid JSON response: %s\n", $body);
        exit(1);
    }

    if (empty($data['success'])) {
        fprintf(STDERR, "API error: %s (code %s)\n", $data['msg'] ?? 'unknown', $data['code'] ?? '?');
        exit(1);
    }

    return $data;
}

// --- Idempotent CSV helpers ---

/**
 * Read existing CSV into an associative array keyed by the first column.
 * Returns [key => value] where value is the second column (float).
 */
function readCsv(string $filename): array
{
    $data = [];
    if (!file_exists($filename)) {
        return $data;
    }
    $fp = fopen($filename, 'r');
    fgetcsv($fp, 0, ',', '"', ''); // skip header
    while (($row = fgetcsv($fp, 0, ',', '"', '')) !== false) {
        if (count($row) >= 2) {
            $data[$row[0]] = (float)$row[1];
        }
    }
    fclose($fp);
    return $data;
}

/**
 * Merge new data into existing data idempotently.
 * Only updates a key if the new value is greater than the existing value.
 * Never removes existing keys.
 */
function mergeData(array $existing, array $new): array
{
    foreach ($new as $key => $value) {
        if (!isset($existing[$key]) || $value > $existing[$key]) {
            $existing[$key] = $value;
        }
    }
    ksort($existing);
    return $existing;
}

/**
 * Write merged data to CSV. Reports what changed.
 */
function writeCsv(string $filename, array $headers, array $data): void
{
    $fp = fopen($filename, 'w');
    fputcsv($fp, $headers, ',', '"', '');
    foreach ($data as $key => $value) {
        fputcsv($fp, [$key, $value], ',', '"', '');
    }
    fclose($fp);
    printf("  %s: %d rows\n", basename($filename), count($data));
}

// --- Step 1: Authenticate ---

echo "Authenticating...\n";

$tokenPath = buildSignedPath('/v1.0/token', ['grant_type' => '1']);
$tokenResp = tuyaRequest($baseUrl, $tokenPath, $clientId, $clientSecret);
$accessToken = $tokenResp['result']['access_token'];

echo "Authenticated.\n";

// --- Step 2: Fetch all add_ele report logs (paginated) ---

echo "Fetching electricity logs...\n";

$startMs = (string)(int)(strtotime('-12 months') * 1000);
$endMs   = (string)(int)(time() * 1000);

$allLogs = [];
$lastRowKey = '';
$page = 0;

do {
    $page++;
    $params = [
        'codes'      => 'add_ele',
        'start_time' => $startMs,
        'end_time'   => $endMs,
        'size'       => '100',
    ];
    if ($lastRowKey !== '') {
        $params['last_row_key'] = $lastRowKey;
    }

    $logPath = buildSignedPath("/v1.0/devices/{$deviceId}/report-logs", $params);
    $logResp = tuyaRequest($baseUrl, $logPath, $clientId, $clientSecret, $accessToken);
    $result = $logResp['result'];

    foreach ($result['logs'] as $entry) {
        $allLogs[] = $entry;
    }

    $hasMore = !empty($result['has_more']);
    $lastRowKey = $result['last_row_key'] ?? '';

    fprintf(STDERR, "  page %d: %d entries (total so far: %d)\n", $page, count($result['logs']), count($allLogs));
} while ($hasMore && $lastRowKey !== '');

printf("Fetched %d add_ele entries.\n", count($allLogs));

// --- Step 3: Aggregate by hour, day, week, month + collect raw ---

// add_ele values are incremental energy in Wh (0.001 kWh)
// Buckets: keyed by file => [period_key => wh_sum]
$hourly  = [];  // keyed by "Y-m-d" file => ["HH:00" => wh]
$daily   = [];  // keyed by "Y-m" file   => ["Y-m-d" => wh]
$weekly  = [];  // keyed by year file     => ["Y-Wnn" => wh]
$monthly = [];  // keyed by year file     => ["Y-mm" => wh]
$raw     = [];  // keyed by "Y-m-d" file  => ["timestamp" => wh]

foreach ($allLogs as $entry) {
    $ts = (int)($entry['event_time'] / 1000);
    $wh = (int)$entry['value'];
    $kwh = round($wh / 1000, 3);

    $day   = date('Y-m-d', $ts);
    $hour  = date('H:00', $ts);
    $month = date('Y-m', $ts);
    $isoWeek = date('o-\\WW', $ts);
    // Year for weekly: use the ISO year (year of the earliest day of that ISO week)
    $isoYear = date('o', $ts);
    $year = date('Y', $ts);

    // Raw: per-day file, keyed by exact timestamp
    $raw[$day][$entry['event_time']] = $kwh;

    // Hourly: per-day file, keyed by hour
    $hourly[$day][$hour] = ($hourly[$day][$hour] ?? 0) + $kwh;

    // Daily: per-month file, keyed by day
    $daily[$month][$day] = ($daily[$month][$day] ?? 0) + $kwh;

    // Weekly: per-year file (ISO year), keyed by ISO week
    $weekly[$isoYear][$isoWeek] = ($weekly[$isoYear][$isoWeek] ?? 0) + $kwh;

    // Monthly: per-year file, keyed by month
    $monthly[$year][$month] = ($monthly[$year][$month] ?? 0) + $kwh;
}

// Round all aggregated values
foreach ($hourly as &$hours) {
    foreach ($hours as &$v) $v = round($v, 3);
}
foreach ($daily as &$days) {
    foreach ($days as &$v) $v = round($v, 3);
}
foreach ($weekly as &$weeks) {
    foreach ($weeks as &$v) $v = round($v, 3);
}
foreach ($monthly as &$months) {
    foreach ($months as &$v) $v = round($v, 3);
}
unset($hours, $days, $weeks, $months, $v);

// --- Step 4: Merge with existing files and write ---

echo "Writing CSVs...\n";

// Raw: data/YYYY-MM-DD-raw.csv (timestamp, kwh)
foreach ($raw as $day => $entries) {
    $file = "{$dataDir}/{$day}-raw.csv";
    $existing = readCsv($file);
    $merged = mergeData($existing, $entries);
    writeCsv($file, ['timestamp', 'kwh'], $merged);
}

// Hourly: data/YYYY-MM-DD-hourly.csv (hour, kwh)
foreach ($hourly as $day => $hours) {
    $file = "{$dataDir}/{$day}-hourly.csv";
    $existing = readCsv($file);
    $merged = mergeData($existing, $hours);
    writeCsv($file, ['hour', 'kwh'], $merged);
}

// Daily: data/YYYY-MM-daily.csv (date, kwh)
foreach ($daily as $month => $days) {
    $file = "{$dataDir}/{$month}-daily.csv";
    $existing = readCsv($file);
    $merged = mergeData($existing, $days);
    writeCsv($file, ['date', 'kwh'], $merged);
}

// Weekly: data/YYYY-weekly.csv (week, kwh)
foreach ($weekly as $year => $weeks) {
    $file = "{$dataDir}/{$year}-weekly.csv";
    $existing = readCsv($file);
    $merged = mergeData($existing, $weeks);
    writeCsv($file, ['week', 'kwh'], $merged);
}

// Monthly: data/YYYY-monthly.csv (month, kwh)
foreach ($monthly as $year => $months) {
    $file = "{$dataDir}/{$year}-monthly.csv";
    $existing = readCsv($file);
    $merged = mergeData($existing, $months);
    writeCsv($file, ['month', 'kwh'], $merged);
}

echo "Done.\n";
