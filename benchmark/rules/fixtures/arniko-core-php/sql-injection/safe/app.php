<?php
class Orders
{
    public function fetch($pdo)
    {
        $statement = $pdo->prepare('SELECT * FROM orders WHERE seat = ?');
        $statement->execute([$_GET['seat']]);
        return $statement;
    }
}
