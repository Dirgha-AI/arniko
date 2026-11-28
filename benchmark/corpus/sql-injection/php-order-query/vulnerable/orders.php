<?php
// Lists the orders of the customer the caller named.
$customer = $_GET['customer'];
$pdo = new PDO(getenv('DATABASE_URL'));
foreach ($pdo->query("SELECT id FROM orders WHERE customer = '$customer'") as $row) {
    echo $row['id'], "\n";
}
