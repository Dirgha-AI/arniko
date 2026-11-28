<?php
// Renders the page the caller asked for.
$page = $_GET['page'];
include $page . '.php';
