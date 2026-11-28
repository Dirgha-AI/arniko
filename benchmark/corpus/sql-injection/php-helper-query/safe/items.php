<?php
// Lists the items whose name the caller typed.
$statement = (new PDO(getenv('DATABASE_URL')))->prepare('SELECT id FROM items WHERE name = :name');
$statement->execute(['name' => $_GET['name'] ?? '']);
foreach ($statement->fetchAll() as $row) {
    echo $row['id'], "\n";
}
