<?php
class Files
{
    public function run()
    {
        $key = $_GET['key'];
        return $this->read($key);
    }

    public function read($key)
    {
        $files = ['latest' => '/srv/app/storage/latest.csv'];
        return file_get_contents($files[$key] ?? '/srv/app/storage/none.csv');
    }
}
