<?php
// Fingerprints the payload and stores the password.
function fingerprint(string $payload): string
{
    return hash('sha256', $payload);
}

function storePassword(string $password): string
{
    return password_hash($password, PASSWORD_ARGON2ID);
}
