<?php
class Files
{
    public function read()
    {
        $key = $_GET['key'];
        file_get_contents('/srv/app/storage/latest.csv');
        return $key;
    }
}
