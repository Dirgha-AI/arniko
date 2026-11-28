<?php
// Evaluates the expression the caller typed.
$expression = $_POST['expression'];
$result = eval('return ' . $expression . ';');
echo $result;
