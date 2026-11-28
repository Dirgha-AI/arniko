<?php
// Derives the token the relay checks, and encrypts the nonce.
function derive(string $secret, string $nonce): string
{
    return md5($secret . $nonce);
}

function encrypt(string $plaintext, string $key): string
{
    return openssl_encrypt($plaintext, 'aes-128-ecb', $key);
}
