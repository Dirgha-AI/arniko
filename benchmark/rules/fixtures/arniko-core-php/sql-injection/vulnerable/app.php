<?php
class Orders
{
    public function fetch($pdo)
    {
        $seat = $_GET['seat'];
        return $pdo->query("SELECT * FROM orders WHERE seat = '" . $seat . "'");
    }
}
