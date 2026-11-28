<?php
// The report filters the page offers. The request picks one; none of them takes
// a value from the request.
$filters = [
    'active' => 'active = true',
    'disabled' => 'active = false',
    'recent' => 'created_at > current_date - 30',
];

$kind = $_GET['kind'] ?? '';
if (!isset($filters[$kind])) {
    http_response_code(404);
    exit('unknown filter');
}

$pdo = new PDO(getenv('DATABASE_URL'));
$count = $pdo->query('SELECT count(*) FROM users WHERE ' . $filters[$kind])->fetchColumn();
echo $count;
