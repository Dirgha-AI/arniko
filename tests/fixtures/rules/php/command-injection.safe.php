<?php
// Converts the document the caller names, with the name escaped.
$name = $_GET['file'] ?? '';
exec('convert ' . escapeshellarg($name) . ' out.png');
echo "queued\n";
