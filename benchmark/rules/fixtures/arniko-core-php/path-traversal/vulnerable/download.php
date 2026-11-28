<?php
// Sends the report the caller asked for.
$name = $_GET['file'];
$path = '/srv/reports/' . $name;
header('Content-Type: text/csv');
readfile($path);
