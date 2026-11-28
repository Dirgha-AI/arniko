<?php
// Opens the queue with the password from the environment.
$queuePassword = getenv('QUEUE_PASSWORD');
if ($queuePassword === false) {
    exit("QUEUE_PASSWORD is not set\n");
}
$redis = new Redis();
$redis->connect('queue.internal', 6379, 2.5, null, 0, 0, ['auth' => $queuePassword]);
