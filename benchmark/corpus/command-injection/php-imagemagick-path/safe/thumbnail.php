<?php
// Converts the uploaded image into a thumbnail, with the path escaped.
$source = $_POST['source'] ?? '';
if (!is_file($source)) {
    http_response_code(400);
    exit('unknown source');
}
shell_exec('convert ' . escapeshellarg($source) . ' -resize 200x200 /srv/thumbs/out.png');
echo "converted";
