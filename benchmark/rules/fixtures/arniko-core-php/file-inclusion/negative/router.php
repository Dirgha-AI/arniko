<?php
// The router loads the controller this service registered. The request cannot
// name a file: the table is written here.
$controllers = [
    'users' => __DIR__ . '/controllers/UsersController.php',
    'reports' => __DIR__ . '/controllers/ReportsController.php',
];

require_once $controllers['users'];
