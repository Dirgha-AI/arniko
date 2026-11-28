<?php
const FILES = ['latest' => '/srv/app/storage/latest.csv'];

class Files
{
    public function read()
    {
        $key = $_GET['key'];
        return file_get_contents(FILES[$key] ?? '/srv/app/storage/none.csv');
    }
}
