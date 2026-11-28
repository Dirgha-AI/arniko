<?php
// Signs the payload with the shared secret, and fingerprints the key.
function sign(string $payload, string $secret): string
{
    return hash_hmac('md5', $payload, $secret);
}

function fingerprint(string $key): string
{
    return md5($key);
}
