<?php
class Handler
{
    public function run()
    {
        return $this->execute('uptime');
    }

    public function execute($command)
    {
        return shell_exec($command);
    }
}
