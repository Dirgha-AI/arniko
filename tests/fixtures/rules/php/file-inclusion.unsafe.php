<?php
// Renders the template the caller named.
$template = $_GET['template'];
include __DIR__ . '/' . $template . '.php';
