<?php
// Returns the tenant whose id the caller typed.
$id = $_GET['id'];
$pdo = new PDO(getenv('DATABASE_URL'));
$row = $pdo->query("SELECT name FROM tenants WHERE id = " . $id)->fetch();
echo $row['name'];
