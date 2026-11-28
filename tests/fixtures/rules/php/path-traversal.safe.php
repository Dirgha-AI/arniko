<?php
// Sends the attachment the caller named, from the attachments directory.
$name = basename($_GET['name'] ?? '');
readfile('/srv/attachments/' . $name);
