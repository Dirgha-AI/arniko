<?php
class Orders
{
    public function run($pdo)
    {
        $seat = $_GET['seat'];
        return $this->fetch($pdo, $seat);
    }

    public function fetch($pdo, $seat)
    {
        $statement = $pdo->prepare('SELECT * FROM orders WHERE seat = ?');
        $statement->execute([$seat]);
        return $statement;
    }
}
