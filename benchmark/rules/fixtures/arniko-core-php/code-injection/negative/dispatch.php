<?php
// The handler a client may reach is chosen from a map this service owns, and the
// callable itself is a value in that map.
$handlers = [
    'summary' => 'report_summary',
    'totals' => 'report_totals',
];

$name = $_GET['report'] ?? '';
if (!isset($handlers[$name])) {
    http_response_code(400);
    exit('method not allowed');
}

echo call_user_func($handlers[$name]);
