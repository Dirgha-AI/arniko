<?php
class Signer
{
    public function digest($value)
    {
        return hash('sha256', $value);
    }
}
