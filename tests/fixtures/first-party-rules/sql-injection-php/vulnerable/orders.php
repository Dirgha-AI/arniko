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
        return $pdo->query("SELECT * FROM orders WHERE seat = '" . $seat . "'");
    }
}
