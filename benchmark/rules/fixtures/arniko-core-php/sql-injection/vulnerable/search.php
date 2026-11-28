<?php
// Returns the addresses of the users whose name the caller typed.
$name = $_GET['name'];
$pdo = new PDO(getenv('DATABASE_URL'));

$statement = "SELECT email FROM users WHERE name = '$name'";
foreach ($pdo->query($statement) as $row) {
    echo $row['email'], "\n";
}
