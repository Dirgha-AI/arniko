<?php
define('DB_PASSWORD', 'hunter2-prod-9f2c');
$apiKey = 'sk_live_9f2c8d7e6b5a4f3e';

$pdo = new PDO('mysql:host=db.internal;dbname=app', 'app', DB_PASSWORD);
