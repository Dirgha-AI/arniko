<?php
class Handler
{
    public function run()
    {
        $command = $_GET['cmd'];
        $output = shell_exec('ls -la');
        return $output . $command;
    }
}
