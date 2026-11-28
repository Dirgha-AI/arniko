<?php
// Sends the attachment the caller named.
$name = $_GET['name'];
readfile('/srv/attachments/' . $name);
