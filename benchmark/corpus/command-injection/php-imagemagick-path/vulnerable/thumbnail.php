<?php
// Converts the uploaded image into a thumbnail.
$source = $_POST['source'];
shell_exec('convert ' . $source . ' -resize 200x200 /srv/thumbs/out.png');
echo "converted";
