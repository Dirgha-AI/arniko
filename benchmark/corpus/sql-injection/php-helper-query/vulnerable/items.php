<?php
// statement_for builds the statement for the filter the caller named.
function statement_for(string $name): string
{
    return "SELECT id FROM items WHERE name = '$name'";
}

$pdo = new PDO(getenv('DATABASE_URL'));
foreach ($pdo->query(statement_for($_GET['name'])) as $row) {
    echo $row['id'], "\n";
}
