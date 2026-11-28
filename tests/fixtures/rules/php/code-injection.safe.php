<?php
// Evaluates a rule from the list this service owns.
$rules = [
    'even' => static fn (int $n): bool => $n % 2 === 0,
    'positive' => static fn (int $n): bool => $n > 0,
];

$rule = $rules[$_POST['rule'] ?? ''] ?? null;
if ($rule === null) {
    http_response_code(404);
    exit('unknown rule');
}
echo $rule((int) $_POST['value']) ? 'yes' : 'no';
