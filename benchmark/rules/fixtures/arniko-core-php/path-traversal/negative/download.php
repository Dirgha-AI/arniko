<?php
// The reports this service publishes, by name. A name that is not in the map is
// refused before any path is built.
$published = [
    'daily' => 'daily-summary.csv',
    'weekly' => 'weekly-summary.csv',
];

$key = $_GET['report'] ?? '';
if (!isset($published[$key])) {
    http_response_code(404);
    exit('no such report');
}

header('Content-Type: text/csv');
readfile('/srv/reports/' . $published[$key]);
