<?php
class Files
{
    public function run()
    {
        $path = $_GET['path'];
        return $this->read($path);
    }

    public function read($path)
    {
        return file_get_contents('/srv/app/storage/' . $path);
    }
}
