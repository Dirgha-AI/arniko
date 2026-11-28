<?php
// Evaluates only the operations this service offers.
$operations = [
    'double' => static fn (float $v): float => $v * 2,
    'square' => static fn (float $v): float => $v * $v,
    'negate' => static fn (float $v): float => -$v,
];

$name = $_POST['operation'] ?? '';
if (!isset($operations[$name])) {
    http_response_code(404);
    exit('unknown operation');
}

echo $operations[$name]((float) $_POST['value']);
