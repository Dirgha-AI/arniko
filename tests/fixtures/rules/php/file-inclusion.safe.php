<?php
// Renders a template from the list this service owns.
$templates = [
    'summary' => __DIR__ . '/templates/summary.php',
    'detail' => __DIR__ . '/templates/detail.php',
];

$name = $_GET['template'] ?? 'summary';
if (!isset($templates[$name])) {
    http_response_code(404);
    exit('no such template');
}
include $templates[$name];
