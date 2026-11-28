<?php
namespace App\Service;

class Runner
{
    public static function execute($command)
    {
        return system($command);
    }
}
