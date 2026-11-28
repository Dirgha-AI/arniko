<?php
// Renders a page from the map this script owns.
$pages = [
    'home' => __DIR__ . '/pages/home.php',
    'about' => __DIR__ . '/pages/about.php',
    'pricing' => __DIR__ . '/pages/pricing.php',
];

$name = $_GET['page'] ?? 'home';
if (!isset($pages[$name])) {
    http_response_code(404);
    exit('no such page');
}

include $pages[$name];
