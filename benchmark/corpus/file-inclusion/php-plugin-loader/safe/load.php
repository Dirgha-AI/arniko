<?php
// Loads a plugin from the list this service ships.
$plugins = [
    'csv' => __DIR__ . '/plugins/csv.php',
    'json' => __DIR__ . '/plugins/json.php',
];

$name = $_GET['plugin'] ?? 'csv';
if (!isset($plugins[$name])) {
    http_response_code(404);
    exit('no such plugin');
}
include $plugins[$name];
