<?php
class Runner
{
    public function run()
    {
        $dir = $_GET['dir'];
        system('ls ' . $dir);
    }
}
