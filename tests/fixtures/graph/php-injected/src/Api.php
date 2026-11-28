<?php
namespace App;

use App\Jobs\Worker;

class Api
{
    private Worker $worker;

    public function __construct(Worker $worker)
    {
        $this->worker = $worker;
    }

    public function dispatch()
    {
        $payload = $_POST['payload'];
        return $this->worker->perform($payload);
    }
}
