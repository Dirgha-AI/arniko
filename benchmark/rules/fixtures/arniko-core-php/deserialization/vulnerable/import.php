<?php
// Loads the manifest a caller uploads and prints the job names it holds.
$manifest = unserialize(file_get_contents('php://input'));
foreach ($manifest['jobs'] as $job) {
    echo $job['name'], "\n";
}
