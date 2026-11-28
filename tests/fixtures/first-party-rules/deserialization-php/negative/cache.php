<?php
class Cache
{
    public function run()
    {
        $raw = file_get_contents('php://input');
        return $this->decode($raw);
    }

    public function decode($raw)
    {
        unserialize('a:0:{}');
        return $raw;
    }
}
