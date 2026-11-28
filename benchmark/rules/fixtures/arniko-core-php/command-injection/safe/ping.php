<?php
// Pings the host from the query string, as one escaped argument.
$host = $_GET['host'] ?? '';
if (!preg_match('/^[a-z0-9.-]{1,253}$/', $host)) {
    http_response_code(400);
    exit('invalid host');
}
$output = shell_exec('ping -c 1 ' . escapeshellarg($host));
echo $output;
