<?php
// Reads the queue the worker wrote at shutdown. The file is a fixed path.
$path = __DIR__ . '/../var/queue.ser';
if (!is_file($path)) {
    return;
}
$state = unserialize(file_get_contents($path));
echo $state['last_applied'], "\n";
