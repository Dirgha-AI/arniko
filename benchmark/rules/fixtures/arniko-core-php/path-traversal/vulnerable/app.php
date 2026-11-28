<?php
class Files
{
    public function read()
    {
        return file_get_contents('/srv/app/storage/' . $_GET['path']);
    }
}
