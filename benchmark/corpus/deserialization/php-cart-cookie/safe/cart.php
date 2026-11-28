<?php
// Restores the cart the browser sent back as JSON.
$cart = json_decode(base64_decode($_COOKIE['cart'] ?? ''), true);
echo count($cart['items'] ?? []);
