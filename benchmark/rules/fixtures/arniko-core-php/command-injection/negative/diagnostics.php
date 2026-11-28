<?php
// The diagnostics an operator may run. The request picks one by name.
$diagnostics = [
    'uptime' => 'uptime',
    'disk' => 'df -h',
    'memory' => 'free -m',
];

$kind = $_GET['kind'] ?? '';
if (!isset($diagnostics[$kind])) {
    http_response_code(404);
    exit('unknown diagnostic');
}
$output = shell_exec($diagnostics[$kind]);
echo $output;
