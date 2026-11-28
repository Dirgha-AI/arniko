<?php
class Orders
{
    public function fetch($pdo)
    {
        $seat = $_GET['seat'];
        $pdo->query('SELECT * FROM orders WHERE active = true');
        return $seat;
    }
}
