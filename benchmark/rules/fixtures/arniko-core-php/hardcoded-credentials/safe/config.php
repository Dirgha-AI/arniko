<?php
$password = getenv('DB_PASSWORD');
if ($password === false) {
    fwrite(STDERR, "DB_PASSWORD is not set\n");
    exit(1);
}

$pdo = new PDO('mysql:host=db.internal;dbname=app', 'app', $password);
