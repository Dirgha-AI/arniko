<?php
// Signs the payload with the shared secret, and fingerprints the key.
function sign(string $payload, string $secret): string
{
    return hash_hmac('sha256', $payload, $secret);
}

function fingerprint(string $key): string
{
    return hash('sha256', $key);
}

function passwordHash(string $password): string
{
    return password_hash($password, PASSWORD_ARGON2ID);
}
