<?php
// Sends the report the caller asked for, from the reports directory only.
$name = basename($_GET['file'] ?? '');
$path = '/srv/reports/' . $name;
if (!is_file($path)) {
    http_response_code(404);
    exit('no such report');
}
header('Content-Type: text/csv');
readfile($path);
