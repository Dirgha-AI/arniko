<?php
// Sends the invoice the caller named, from the invoices directory.
$file = basename($_GET['invoice'] ?? '');
if (!is_file('/srv/invoices/' . $file)) {
    http_response_code(404);
    exit('not found');
}
header('Content-Type: application/pdf');
echo file_get_contents('/srv/invoices/' . $file);
