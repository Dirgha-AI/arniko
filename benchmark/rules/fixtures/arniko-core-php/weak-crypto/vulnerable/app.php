<?php
class Signer
{
    public function digest($value)
    {
        return md5($value);
    }
}
