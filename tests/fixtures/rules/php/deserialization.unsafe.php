<?php
// Loads the session the caller sent.
$blob = $_COOKIE['session'];
$session = unserialize(base64_decode($blob));
echo $session['user'];
