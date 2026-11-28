<?php
// Evaluates the rule the caller typed.
$expression = $_POST['expression'];
$matched = eval('return ' . $expression . ';');
echo $matched ? 'yes' : 'no';
