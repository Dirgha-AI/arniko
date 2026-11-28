<?php
class Cache
{
    public function load()
    {
        $raw = file_get_contents('php://input');
        return unserialize($raw);
    }
}
