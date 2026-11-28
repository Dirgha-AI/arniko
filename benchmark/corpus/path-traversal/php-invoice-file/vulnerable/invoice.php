<?php
// Sends the invoice the caller named.
$file = $_GET['invoice'];
header('Content-Type: application/pdf');
echo file_get_contents('/srv/invoices/' . $file);
