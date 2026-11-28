<?php
// Returns the addresses of the users whose name the caller typed.
$name = $_GET['name'] ?? '';
$pdo = new PDO(getenv('DATABASE_URL'));

$statement = $pdo->prepare('SELECT email FROM users WHERE name = :name');
$statement->execute(['name' => $name]);
foreach ($statement->fetchAll() as $row) {
    echo $row['email'], "\n";
}
