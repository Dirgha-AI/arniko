<?php
// Fingerprints the payload and stores the password.
function fingerprint(string $payload): string
{
    return sha1($payload);
}

function storePassword(string $password): string
{
    return md5($password);
}
