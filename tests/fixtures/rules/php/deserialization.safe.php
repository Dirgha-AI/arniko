<?php
// Loads the session the caller sent as JSON.
$blob = $_COOKIE['session'] ?? '';
$session = json_decode(base64_decode($blob), true);
echo $session['user'];
