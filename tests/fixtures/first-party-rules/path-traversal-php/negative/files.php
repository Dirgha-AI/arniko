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
        file_get_contents('/srv/app/storage/latest.csv');
        return $key;
    }
}
