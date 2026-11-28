<?php
// Lists the orders of the customer the caller named.
$customer = $_GET['customer'] ?? '';
$pdo = new PDO(getenv('DATABASE_URL'));
$statement = $pdo->prepare('SELECT id FROM orders WHERE customer = :customer');
$statement->execute(['customer' => $customer]);
foreach ($statement->fetchAll() as $row) {
    echo $row['id'], "\n";
}
