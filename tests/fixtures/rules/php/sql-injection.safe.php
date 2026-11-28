<?php
// Returns the tenant whose id the caller typed.
$id = $_GET['id'] ?? '';
$pdo = new PDO(getenv('DATABASE_URL'));
$statement = $pdo->prepare('SELECT name FROM tenants WHERE id = :id');
$statement->execute(['id' => $id]);
echo $statement->fetch()['name'];
