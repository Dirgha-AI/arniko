<?php
// Opens the queue with the password this file has always had.
$queuePassword = 's3cr3t-queue-password';
$redis = new Redis();
$redis->connect('queue.internal', 6379, 2.5, null, 0, 0, ['auth' => $queuePassword]);
