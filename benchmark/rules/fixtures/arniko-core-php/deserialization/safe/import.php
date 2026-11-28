<?php
// Loads the manifest a caller uploads as JSON, and prints the job names.
$manifest = json_decode(file_get_contents('php://input'), true, 16, JSON_THROW_ON_ERROR);
foreach ($manifest['jobs'] as $job) {
    echo $job['name'], "\n";
}
