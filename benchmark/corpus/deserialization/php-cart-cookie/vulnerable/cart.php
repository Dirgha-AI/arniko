<?php
// Restores the cart the browser sent back.
$cart = unserialize(base64_decode($_COOKIE['cart']));
echo count($cart['items']);
