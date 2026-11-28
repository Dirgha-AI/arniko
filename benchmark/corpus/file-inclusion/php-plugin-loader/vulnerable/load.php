<?php
// Loads the plugin the caller named.
$plugin = $_GET['plugin'];
include __DIR__ . '/plugins/' . $plugin . '.php';
