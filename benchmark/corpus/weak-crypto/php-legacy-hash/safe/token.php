<?php
// Derives the token the relay checks, and encrypts the nonce.
function derive(string $secret, string $nonce): string
{
    return hash_hmac('sha256', $nonce, $secret);
}

function encrypt(string $plaintext, string $key): string
{
    $nonce = random_bytes(12);
    return base64_encode($nonce . openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce));
}
