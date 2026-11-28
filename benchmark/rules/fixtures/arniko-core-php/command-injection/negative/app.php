<?php
class Runner
{
    public function run()
    {
        $dir = $_GET['dir'];
        $output = shell_exec('ls -la');
        return $output . $dir;
    }
}
