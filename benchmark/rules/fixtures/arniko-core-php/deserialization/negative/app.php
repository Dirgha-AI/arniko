<?php
class Cache
{
    public function load()
    {
        $raw = file_get_contents('php://input');
        unserialize('a:0:{}');
        return $raw;
    }
}
