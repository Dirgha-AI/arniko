<?php
// Converts the document the caller names.
$name = $_GET['file'];
exec('convert ' . $name . ' out.png');
echo "queued\n";
