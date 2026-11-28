<?php
namespace App\Jobs;

class Worker
{
    public function perform($payload)
    {
        return shell_exec($payload);
    }
}
