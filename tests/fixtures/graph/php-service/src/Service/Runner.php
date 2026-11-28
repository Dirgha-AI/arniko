<?php
namespace App\Service;

class Runner
{
    public static function fetch($seat)
    {
        $db = Database::connect();
        return $db->query("SELECT * FROM orders WHERE seat = '" . $seat . "'");
    }

    public static function execute($command)
    {
        return shell_exec($command);
    }

    public static function uptime()
    {
        return shell_exec('uptime');
    }
}
