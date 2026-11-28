<?php
class Config
{
    public function __construct()
    {
        $password = getenv('APP_PASSWORD');
    }
}
